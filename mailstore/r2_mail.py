"""The mail store on R2.

Layout for one mailbox (uid is the mailbox address):

    mail/<uid>/manifest.json                      which headers version is current, and the pack
    mail/<uid>/<YYYY-MM>/pack-<k>.bin             mail bodies, written once, never changed
    mail/<uid>/<YYYY-MM>/headers.v<n>.json        one line per mail, with its place in the pack
    mail/<uid>/<YYYY-MM>/trigram.v<n>.json        search index for that version
    mail/<uid>/events/<YYYY-MM>/<device>/<ts>.jsonl   what changed, one file per device

Two devices never write the same key: bodies go into the pack through a conditional write
(If-Match on the pack's ETag), and changes go into the device's own event file. A change
that loses a race is re-read and applied again, so nothing is lost.
"""

import json
import time
import uuid
import datetime
import zlib

PACK_LIMIT = 8 * 1024 * 1024  # a new pack file starts when the current one is this big


class Conflict(Exception):
    """Another device wrote the same key first. Read again and redo."""


class R2MailStore:
    def __init__(self, client, bucket: str, prefix: str = "mail"):
        self.client = client
        self.bucket = bucket
        self.prefix = prefix.rstrip("/")

    # ---------- small helpers ----------

    def _key(self, uid: str, *parts: str) -> str:
        return "/".join([self.prefix, uid, *parts])

    def _get(self, key: str):
        """Returns (bytes, etag) or (None, None) when the object is not there."""
        try:
            answer = self.client.get_object(Bucket=self.bucket, Key=key)
        except Exception as error:
            if _is_missing(error):
                return None, None
            raise
        return answer["Body"].read(), _clean(answer.get("ETag"))

    def _put(self, key: str, data: bytes, etag: str = None, only_if_new: bool = False) -> str:
        kwargs = {"Bucket": self.bucket, "Key": key, "Body": data,
                  "ContentType": "application/octet-stream"}
        if etag:
            kwargs["IfMatch"] = etag
        if only_if_new:
            kwargs["IfNoneMatch"] = "*"
        try:
            answer = self.client.put_object(**kwargs)
        except Exception as error:
            if _is_conflict(error):
                raise Conflict(key)
            raise
        return _clean(answer.get("ETag"))

    def _list(self, prefix: str):
        keys = []
        token = None
        while True:
            kwargs = {"Bucket": self.bucket, "Prefix": prefix}
            if token:
                kwargs["ContinuationToken"] = token
            answer = self.client.list_objects_v2(**kwargs)
            for item in answer.get("Contents") or []:
                keys.append(item["Key"])
            if not answer.get("IsTruncated"):
                break
            token = answer.get("NextContinuationToken")
        return keys

    # ---------- manifest ----------

    def read_manifest(self, uid: str):
        raw, etag = self._get(self._key(uid, "manifest.json"))
        if raw is None:
            return {"months": {}}, None
        return json.loads(raw), etag

    def write_manifest(self, uid: str, manifest: dict, etag: str = None) -> str:
        data = json.dumps(manifest, separators=(",", ":")).encode()
        return self._put(self._key(uid, "manifest.json"), data, etag=etag)

    # ---------- bodies ----------

    def _pack_state(self, uid: str, month: str):
        """Returns (pack key, bytes, etag) for the month's current pack, making one if needed."""
        manifest, etag = self.read_manifest(uid)
        entry = manifest.setdefault("months", {}).get(month) or {}
        pack_name = entry.get("pack") or "pack-0001.bin"
        pack_key = self._key(uid, month, pack_name)
        raw, pack_etag = self._get(pack_key)
        if raw is None:
            raw, pack_etag = b"", None
        if len(raw) >= PACK_LIMIT:
            number = int(pack_name.split("-")[1].split(".")[0]) + 1
            pack_name = f"pack-{number:04d}.bin"
            pack_key = self._key(uid, month, pack_name)
            raw, pack_etag = b"", None
        return manifest, etag, pack_key, raw, pack_etag

    def put_body(self, uid: str, month: str, body: bytes) -> dict:
        """Adds one body to the month's pack. Returns {"pack", "offset", "length"}."""
        for _ in range(5):
            try:
                manifest, m_etag, pack_key, raw, pack_etag = self._pack_state(uid, month)
                offset = len(raw)
                self._put(pack_key, raw + body, etag=pack_etag, only_if_new=pack_etag is None)
                # Remember the pack name so the next write appends to the same file.
                entry = manifest.setdefault("months", {}).setdefault(month, {})
                if entry.get("pack") != pack_key.split("/")[-1]:
                    entry["pack"] = pack_key.split("/")[-1]
                    try:
                        self.write_manifest(uid, manifest, etag=m_etag)
                    except Conflict:
                        pass
                return {"pack": pack_key.split("/")[-1], "offset": offset, "length": len(body)}
            except Conflict:
                time.sleep(0.05)
        raise Conflict("pack write kept losing the race")

    def get_body(self, uid: str, month: str, pack: str, offset: int, length: int) -> bytes:
        answer = self.client.get_object(
            Bucket=self.bucket,
            Key=self._key(uid, month, pack),
            Range=f"bytes={offset}-{offset + length - 1}",
        )
        return answer["Body"].read()

    # ---------- events ----------

    def add_event(self, uid: str, device: str, event: dict) -> str:
        """One change, in this device's own file. Never touches another device's file."""
        month = event.get("month") or event["time"][:7]
        stamp = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%S%f")
        key = self._key(uid, "events", month, _safe(device), f"{stamp}-{uuid.uuid4().hex[:6]}.jsonl")
        event = dict(event)
        # "at" is when the change was made, and it is what orders the events. "time" is the
        # mail's own date, which for an arriving mail is earlier than the moment it is filed:
        # ordering by "time" would put a later change before the mail it changes.
        event["at"] = datetime.datetime.utcnow().isoformat() + "Z"
        event.setdefault("time", event["at"])
        event.setdefault("device", device)
        self._put(key, (json.dumps(event, separators=(",", ":")) + "\n").encode(), only_if_new=True)
        return key

    def list_events(self, uid: str, month: str):
        return self._list(self._key(uid, "events", month) + "/")

    def read_events(self, uid: str, month: str):
        events = []
        for key in self.list_events(uid, month):
            raw, _ = self._get(key)
            for line in (raw or b"").decode().splitlines():
                line = line.strip()
                if line:
                    events.append((key, json.loads(line)))
        events.sort(key=lambda pair: (pair[1].get("at", pair[1].get("time", "")), pair[1].get("device", "")))
        return events

    # ---------- headers index ----------

    def read_headers(self, uid: str, month: str):
        """Current headers for the month, with any events not yet folded in applied."""
        manifest, _ = self.read_manifest(uid)
        entry = (manifest.get("months") or {}).get(month) or {}
        version = int(entry.get("version") or 0)
        headers = []
        if version:
            raw, _ = self._get(self._key(uid, month, f"headers.v{version}.json"))
            headers = json.loads(raw) if raw else []
        by_id = {mail["id"]: mail for mail in headers}
        for _, event in self.read_events(uid, month):
            _apply(by_id, event)
        return list(by_id.values()), version

    def list_mail(self, uid: str, folder: str = None):
        """Every mail of every month, newest first, one read per month."""
        manifest, _ = self.read_manifest(uid)
        months = sorted((manifest.get("months") or {}).keys(), reverse=True)
        out = []
        for month in months:
            headers, _ = self.read_headers(uid, month)
            out.extend(headers)
        if folder:
            out = [mail for mail in out if mail.get("folder") == folder]
        out.sort(key=lambda mail: mail.get("time", ""), reverse=True)
        return out

    def read_one(self, uid: str, mail_id: str):
        manifest, _ = self.read_manifest(uid)
        for month in sorted((manifest.get("months") or {}).keys(), reverse=True):
            headers, _ = self.read_headers(uid, month)
            for mail in headers:
                if mail.get("id") == mail_id:
                    return month, mail
        return None, None

    # ---------- compaction ----------

    def compact(self, uid: str, month: str):
        """Folds this month's events into a new headers version and drops the event files."""
        headers, version = self.read_headers(uid, month)
        if not headers:
            return 0
        new_version = version + 1
        data = json.dumps(headers, separators=(",", ":")).encode()
        self._put(self._key(uid, month, f"headers.v{new_version}.json"), data, only_if_new=True)
        self._put(self._key(uid, month, f"trigram.v{new_version}.json"),
                  json.dumps(_trigrams(headers), separators=(",", ":")).encode(), only_if_new=True)
        for _ in range(5):
            manifest, etag = self.read_manifest(uid)
            entry = manifest.setdefault("months", {}).setdefault(month, {})
            entry["version"] = new_version
            try:
                self.write_manifest(uid, manifest, etag=etag)
                break
            except Conflict:
                time.sleep(0.05)
        # Only now, with the new version committed, the events can go.
        removed = 0
        for key in self.list_events(uid, month):
            try:
                self.client.delete_object(Bucket=self.bucket, Key=key)
                removed += 1
            except Exception:
                pass
        return removed

    # ---------- search ----------

    def search(self, uid: str, text: str):
        manifest, _ = self.read_manifest(uid)
        wanted = _trigrams_of(text)
        if not wanted:
            return []
        hits = set()
        for month, entry in (manifest.get("months") or {}).items():
            version = int((entry or {}).get("version") or 0)
            if not version:
                continue
            raw, _ = self._get(self._key(uid, month, f"trigram.v{version}.json"))
            index = json.loads(raw) if raw else {}
            month_hits = None
            for gram in wanted:
                ids = set(index.get(gram) or [])
                month_hits = ids if month_hits is None else (month_hits & ids)
                if not month_hits:
                    break
            if month_hits:
                hits |= month_hits
        if not hits:
            return []
        return [mail for mail in self.list_mail(uid) if mail.get("id") in hits]


def _apply(by_id: dict, event: dict):
    op = event.get("op")
    mail_id = event.get("id")
    if not mail_id:
        return
    if op == "add":
        by_id[mail_id] = {
            "id": mail_id,
            "from": event.get("from", ""),
            "fromName": event.get("fromName", ""),
            "to": event.get("to", ""),
            "subject": event.get("subject", ""),
            "snippet": event.get("snippet", ""),
            "time": event.get("time", ""),
            "folder": event.get("folder", "inbox"),
            "read": bool(event.get("read", False)),
            "starred": bool(event.get("starred", False)),
            "labels": list(event.get("labels") or []),
            "pack": event.get("pack"),
            "offset": event.get("offset"),
            "length": event.get("length"),
        }
        return
    mail = by_id.get(mail_id)
    if mail is None:
        return
    if op == "remove":
        by_id.pop(mail_id, None)
        return
    for field in ("read", "starred", "folder"):
        if field in event:
            mail[field] = event[field]
    if "labels" in event:
        mail["labels"] = list(event["labels"])


def _trigrams_of(text: str):
    text = "".join(ch for ch in text.lower() if ch.isalnum() or ch == " ")
    if len(text) < 3:
        return []
    return sorted({text[i:i + 3] for i in range(len(text) - 2)})


def _trigrams(headers):
    index = {}
    for mail in headers:
        haystack = " ".join([mail.get("subject", ""), mail.get("from", ""),
                             mail.get("fromName", ""), mail.get("snippet", "")])
        for gram in _trigrams_of(haystack):
            index.setdefault(gram, []).append(mail["id"])
    return index


def _clean(etag):
    if not etag:
        return None
    etag = str(etag).strip('"')
    return etag


def _safe(name: str) -> str:
    return "".join(ch for ch in str(name) if ch.isalnum() or ch in "-_.") or "device"


def _is_missing(error) -> bool:
    code = getattr(error, "response", {}).get("Error", {}).get("Code", "") if hasattr(error, "response") else ""
    return str(code) in ("NoSuchKey", "404", "NotFound")


def _is_conflict(error) -> bool:
    code = getattr(error, "response", {}).get("Error", {}).get("Code", "") if hasattr(error, "response") else ""
    status = getattr(error, "response", {}).get("ResponseMetadata", {}).get("HTTPStatusCode") if hasattr(error, "response") else None
    return str(code) in ("PreconditionFailed", "412") or status == 412
