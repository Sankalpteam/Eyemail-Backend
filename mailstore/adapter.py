"""One door to the mail, whichever store is switched on.

MAIL_STORE=r2  -> mail lives in R2 (packs, headers index, per-device events)
anything else  -> mail lives in Firestore, as it does today

The routes ask this module, so switching stores is one environment variable and nothing
else in the code has to know where the mail sits.
"""

import os
import datetime

from mailstore.r2_mail import R2MailStore, Conflict

_store = None


def enabled() -> bool:
    return os.environ.get("MAIL_STORE", "").strip().lower() == "r2"


def store():
    """The R2 mail store, built once from the same credentials the attachments use."""
    global _store
    if _store is None:
        import shared.core as core

        if not core.r2_on():
            raise RuntimeError("R2 is not configured; MAIL_STORE=r2 cannot work.")
        _store = R2MailStore(core.r2_client(), core.R2_BUCKET)
    return _store


def _month(stamp: str) -> str:
    return (stamp or "")[:7] or datetime.datetime.utcnow().strftime("%Y-%m")


def list_messages(uid: str, folder: str, take: int):
    """The mailbox as the page wants it: newest first, bodies left in the pack."""
    mails = store().list_mail(uid)
    if folder == "starred":
        mails = [m for m in mails if m.get("starred")]
    elif folder != "all":
        mails = [m for m in mails if m.get("folder") == folder]
    rows = []
    for mail in mails[:take]:
        rows.append({
            "id": mail.get("id"),
            "from": mail.get("from", ""),
            "fromName": mail.get("fromName", ""),
            "to": mail.get("to", ""),
            "subject": mail.get("subject", ""),
            "snippet": mail.get("snippet", ""),
            "createdAt": mail.get("time", ""),
            "folder": mail.get("folder", "inbox"),
            "read": bool(mail.get("read")),
            "starred": bool(mail.get("starred")),
            "labels": list(mail.get("labels") or []),
        })
    return rows, len(mails)


def get_message(uid: str, mail_id: str):
    """One mail, with its body read out of the pack."""
    month, mail = store().read_one(uid, mail_id)
    if mail is None:
        return None
    body = b""
    if mail.get("pack") and mail.get("length"):
        body = store().get_body(uid, month, mail["pack"], int(mail["offset"]), int(mail["length"]))
    out = dict(mail)
    out["createdAt"] = mail.get("time", "")
    out["body"] = body.decode("utf-8", "replace")
    return out


def add_message(uid: str, doc: dict, device: str = "server"):
    """A new mail: body into the pack, one add event into this device's file."""
    body = str(doc.get("body") or "").encode()
    stamp = str(doc.get("createdAt") or datetime.datetime.utcnow().isoformat() + "Z")
    month = _month(stamp)
    place = store().put_body(uid, month, body)
    store().add_event(uid, device, {
        "op": "add",
        "id": doc["id"],
        "month": month,
        "from": doc.get("from", ""),
        "fromName": doc.get("fromName", ""),
        "to": doc.get("to", ""),
        "subject": doc.get("subject", ""),
        "snippet": doc.get("snippet", "") or str(doc.get("body") or "")[:120],
        "folder": doc.get("folder", "inbox"),
        "read": bool(doc.get("read")),
        "starred": bool(doc.get("starred")),
        "labels": list(doc.get("labels") or []),
        "time": stamp,
        **place,
    })
    return doc["id"]


def patch_message(uid: str, mail_id: str, patch: dict, device: str = "server"):
    """A change to one mail: one event, no rewrite of the index."""
    event = {"op": "set", "id": mail_id, "device": device}
    month = None
    found_month, mail = store().read_one(uid, mail_id)
    if mail is None:
        return False
    month = found_month
    for field in ("read", "starred", "folder", "labels"):
        if field in patch:
            event[field] = patch[field]
    if not month:
        return False
    event["month"] = month
    store().add_event(uid, device, event)
    return True


def remove_message(uid: str, mail_id: str, device: str = "server"):
    month, mail = store().read_one(uid, mail_id)
    if mail is None:
        return False
    store().add_event(uid, device, {"op": "remove", "id": mail_id, "month": month})
    return True


def search(uid: str, text: str, take: int = 50):
    hits = store().search(uid, text)
    return hits[:take]


def compact(uid: str, month: str = None):
    """Folds events into the headers index. Called by the cleanup job."""
    manifest, _ = store().read_manifest(uid)
    months = [month] if month else list((manifest.get("months") or {}).keys())
    removed = 0
    for name in months:
        removed += store().compact(uid, name)
    return removed


def all_mailboxes():
    """Every mailbox that has mail in the bucket, read from the key prefixes."""
    client = store().client
    prefix = store().prefix + "/"
    uids = []
    token = None
    while True:
        kwargs = {"Bucket": store().bucket, "Prefix": prefix, "Delimiter": "/"}
        if token:
            kwargs["ContinuationToken"] = token
        answer = client.list_objects_v2(**kwargs)
        for item in answer.get("CommonPrefixes") or []:
            uid = item["Prefix"][len(prefix):].strip("/")
            if uid:
                uids.append(uid)
        if not answer.get("IsTruncated"):
            break
        token = answer.get("NextContinuationToken")
    return uids
