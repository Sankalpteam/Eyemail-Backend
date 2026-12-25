import asyncio

import os

import json

import re

import time

import hashlib

import secrets

import json as _json

from email import policy

from email.parser import Parser

from email.utils import parseaddr, getaddresses

from datetime import datetime, timedelta, timezone

from fastapi import Cookie, FastAPI, HTTPException, Header, Depends, Request, Response

from fastapi.responses import JSONResponse, RedirectResponse

from fastapi.middleware.cors import CORSMiddleware

from typing import List

from pydantic import BaseModel, EmailStr, Field

import requests

from mail import ses

import firebase_admin

try:  # the messaging module is what FCM needs; absent, push simply stays off
    from firebase_admin import messaging
except Exception:  # pragma: no cover
    messaging = None

from firebase_admin import credentials, auth, firestore, db as rtdb

# No default: the old database is gone, and a stale address here would answer as if the
# person had no record. Empty means Realtime Database is not in use, and every read returns
# nothing instead of failing.
RTDB_URL = os.environ.get("FIREBASE_DATABASE_URL", "").strip().rstrip("/")
RTDB_ON = bool(RTDB_URL)

if not firebase_admin._apps:
    sa_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON")
    if sa_json:
        cred_dict = json.loads(sa_json)
        cred = credentials.Certificate(cred_dict)
    elif os.path.exists("serviceAccountKey.json"):
        cred = credentials.Certificate("serviceAccountKey.json")
    else:
        raise RuntimeError("Missing FIREBASE_SERVICE_ACCOUNT_JSON environment variable.")
    options = {"databaseURL": RTDB_URL} if RTDB_ON else {}
    firebase_admin.initialize_app(cred, options)


class _OffRef:
    """A stand-in for a database that is not in use.

    Every call answers as "nothing here" and every write is dropped, so a route that still
    reaches for Realtime Database cannot fail the request; it simply finds no record.
    """

    def get(self):
        return None

    def set(self, _value):
        return None

    def update(self, _value):
        return None

    def delete(self):
        return None

    def push(self, _value=None):
        class _Done:
            key = "off"
        return _Done()

    def child(self, _name):
        return self

    def transaction(self, _fn):
        return None


if not RTDB_ON:
    rtdb.reference = lambda _path="": _OffRef()


fs_db = firestore.client()

ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS",
    "https://eyemail.in,https://www.eyemail.in,https://eyemail.indoworkspace.in,https://sankalpteam.github.io,https://indoworkspace.github.io,http://localhost:5500,http://127.0.0.1:5500"
).split(",")

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")

INTERNAL_API_SECRET = os.environ.get("INTERNAL_API_SECRET", "")

WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")

DOMAIN_NAME = "eyemail.in"

FREE_STORAGE_LIMIT_BYTES = 1 * 1024 * 1024 * 1024  # 1 GB Free Storage

PLAN_STORAGE_BYTES = {
    "free": 1 * 1024 * 1024 * 1024,      # 1 GB
    "plus": 2 * 1024 * 1024 * 1024,      # 2 GB, Rs 99, the personal plan
    "basic": 2 * 1024 * 1024 * 1024,     # 2 GB, Rs 49
    "business": 5 * 1024 * 1024 * 1024,  # 5 GB, Rs 99, with a domain
}

def plan_storage_bytes(plan: str) -> int:
    """The ceiling for a plan. An unknown plan gets the free ceiling, never more."""
    return PLAN_STORAGE_BYTES.get(str(plan or "free").lower(), FREE_STORAGE_LIMIT_BYTES)

FREE_DAILY_EXTERNAL_LIMIT = int(os.environ.get("DAILY_EXTERNAL_LIMIT", "50"))

PAID_DAILY_EXTERNAL_LIMIT = 500

OTP_EXPIRY_SECONDS = 300  # 5 minutes

SIGNUP_OTP_EXPIRY_SECONDS = 600  # 10 minutes to enter the signup code

SIGNUP_VERIFIED_TTL_SECONDS = 900  # 15 minutes to finish registration after verifying

RESERVED_USERNAMES = {
    "admin", "administrator", "support", "help", "info", "contact",
    "noreply", "no-reply", "welcome", "security", "billing", "postmaster",
    "abuse", "eyemail", "founder", "developer", "team", "mail", "root", "system"
}

class RegisterMailboxRequest(BaseModel):
    username: str
    name: str
    recovery_email: EmailStr
    # What the person accepted, and when. Optional so an older client still works, but a
    # signup from the current app or site always carries it.
    terms_version: str | None = None
    terms_accepted_at: str | None = None
    # "personal" or "business". It decides whether a plan and a domain exist at all.
    account_type: str = "personal"

class VerifyLoginOtpRequest(BaseModel):
    otp: str

class SignupOtpRequest(BaseModel):
    recovery_email: EmailStr

class VerifySignupOtpRequest(BaseModel):
    otp: str

class ForgotPasswordRequest(BaseModel):
    eyemail: str

class AddBusinessDomainRequest(BaseModel):
    domain: str

class SendEmailRequest(BaseModel):
    to: EmailStr
    subject: str
    body: str
    cc: List[EmailStr] = Field(default_factory=list)
    bcc: List[EmailStr] = Field(default_factory=list)
    # Optional. When given it must be an address this account owns, or the mail leaves
    # as the main address instead. Never trusted as typed.
    fromAddress: str = ""
    # Files already uploaded: [{key, name, size, type}]. The key is checked against the
    # sender's own prefix before anything is attached.
    attachments: List[dict] = Field(default_factory=list)

class DeleteMessagesRequest(BaseModel):
    ids: List[str]

class RecoveryEmailRequest(BaseModel):
    recovery_email: EmailStr

class OtpOnlyRequest(BaseModel):
    otp: str

class PublicSignupRequest(BaseModel):
    username: str
    name: str = ""
    recovery_email: EmailStr
    password: str
    # A business signup does not ask for an address, so the server may take the next free
    # one instead of refusing the person whose name is already used.
    auto_address: bool = False

class InternalSendMailRequest(BaseModel):
    to: EmailStr
    subject: str
    body: str
    sender_name: str = "Indoworkspace Security"

INDO_ACCOUNT_URL = os.environ.get("INDO_ACCOUNT_URL", "").strip().rstrip("/")

INDO_ACCOUNT_CACHE_SECONDS = int(os.environ.get("INDO_ACCOUNT_CACHE_SECONDS", "60"))

_indo_cache: dict = {}

ACCOUNT_KINDS = ("personal", "business")

def _kind_of(address: str) -> str:
    """Which tree this person belongs to: personal, or business.

    The record says so itself, so a personal address can never be answered out of the
    company tree and the reverse. The path is only a fallback for an old record.
    """
    record = read_profile(address)
    if isinstance(record, dict) and record:
        if str(record.get("accountType") or "").lower() == "business":
            return "business"
        return "personal"
    if isinstance(rtdb.reference(panel_path(address)).get(), dict):
        return "business"
    if isinstance(rtdb.reference(profile_path(address)).get(), dict):
        return "personal"
    return ""

def _indo_whoami(token: str, kind: str = ""):
    """Ask Indo-Account who this token belongs to. None if it cannot say.

    The answer is kept for a minute, because every request carries the same token and a
    round trip on each of them would make the mailbox slow for no gain.
    """
    if not INDO_ACCOUNT_URL:
        return None
    now = time.time()
    kept = _indo_cache.get((token, kind))
    if kept and now - kept[0] < INDO_ACCOUNT_CACHE_SECONDS:
        return kept[1]
    try:
        params = {"kind": kind} if kind else None
        res = requests.get(
            f"{INDO_ACCOUNT_URL}/api/v1/me",
            params=params,
            headers={"Authorization": f"Bearer {token}"},
            timeout=6,
        )
        if res.status_code != 200:
            return None
        data = res.json()
        address = str(data.get("eyemail_id") or data.get("indo_id") or data.get("email") or "").strip().lower()
        if "@" not in address:
            return None
        _indo_cache[(token, kind)] = (now, address)
        if len(_indo_cache) > 500:
            for key in list(_indo_cache)[:100]:
                _indo_cache.pop(key, None)
        return address
    except Exception as error:
        print(f"[identity] could not ask Indo-Account: {error}", flush=True)
        return None

def verify_caller(
    authorization: str = Header(None),
    x_account_kind: str = Header(None),
    eyemail_session: str = Cookie(None),
):
    """Who is calling. Firebase today, Indo-Account as well once it is switched on.

    One place, so the day the identity service changes, no route has to be touched. A
    session set by the code exchange counts as a credential too, so a page that came back
    from Indo Account does not have to hold a Firebase token as well.
    """
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ")[1].strip()
    elif eyemail_session:
        token = eyemail_session.strip()
    else:
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    kind = (x_account_kind or "").strip().lower()
    if kind and kind not in ACCOUNT_KINDS:
        raise HTTPException(status_code=400, detail="Say personal or business.")

    # A session name stands for the tokens kept on our side. The access token inside is
    # replaced when it runs out, so a person is not signed out every hour.
    if token.startswith("sess_"):
        held_address, held_token = session_access(token)
        if not held_token:
            raise HTTPException(status_code=401, detail="Invalid or expired sign in")
        token = held_token

    try:
        claims = auth.verify_id_token(token)
    except Exception:
        claims = None

    if claims is None and eyemail_session:
        from shared import identity

        answer = identity.token_still_good(token) or {}
        address = str(answer.get("user_id") or answer.get("eyemail_id") or "").strip().lower()
        if answer.get("valid") and "@" in address:
            claims = {"uid": address, "email": address, "source": "indo-session"}

    if claims is None:
        # Their internal check is the one that knows a token from the code exchange, and it
        # names the address as eyemail_id. /me is only a fallback for their browser tokens.
        address = ""
        try:
            from shared import identity

            status, body = identity.token_still_good(token, with_status=True)
            if status == 200 and isinstance(body, dict):
                address = str(body.get("eyemail_id") or "").strip().lower()
        except Exception:
            address = ""
        if "@" not in address:
            address = _indo_whoami(token, kind) or ""
        if "@" not in address:
            raise HTTPException(status_code=401, detail="Invalid or expired sign in")
        claims = {"uid": address, "email": address, "source": "indo-account"}

    address = str(claims.get("uid") or "").strip().lower()
    # A page can only reach the tree it named. A personal sign in cannot open a company
    # mailbox, and a company sign in cannot open a personal one.
    if kind and address:
        actual = _kind_of(address)
        if actual and actual != kind:
            raise HTTPException(
                status_code=403,
                detail=f"That is a {actual} account. Sign in on the {actual} tab.",
            )
        claims["kind"] = actual or kind
    return claims

def verify_firebase_user(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.split("Bearer ")[1].strip()
    try:
        return auth.verify_id_token(token)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired Firebase token")

def verify_internal_secret(x_api_key: str = Header(None)):
    if not INTERNAL_API_SECRET or not x_api_key or not secrets.compare_digest(x_api_key, INTERNAL_API_SECRET):
        raise HTTPException(status_code=403, detail="Unauthorized internal service request")
    return True

def validate_username_format(raw_username: str) -> str:
    username = raw_username.strip().lower()
    if "@" in username:
        username = username.split("@")[0]
    if not re.match(r"^[a-z0-9][a-z0-9._]{1,28}[a-z0-9]$", username) or ".." in username:
        raise HTTPException(
            status_code=400,
            detail="Username must be 3-30 characters (letters, numbers, dots, underscores)."
        )
    if username in RESERVED_USERNAMES:
        raise HTTPException(status_code=400, detail="This username is reserved.")
    return username

def sweep_pending(max_nodes: int = 20, older_than_seconds: int = 86400) -> int:
    """Delete abandoned signups.

    Nothing ever revisited a pending node once the person stopped, so every signup that was
    started and left held a node with an OTP in it for the life of the service. A slice is
    swept whenever someone starts a new one, which is the only moment the cost is worth it.
    """
    removed = 0
    try:
        root = rtdb.reference("pending")
        data = root.get() or {}
        if not isinstance(data, dict):
            return 0
        cutoff = time.time() - older_than_seconds
        for key, value in list(data.items()):
            if removed >= max_nodes:
                break
            if not isinstance(value, dict):
                continue
            otp = value.get("otp") or {}
            verified = value.get("verified") or {}
            stamp = 0
            for part in (otp, verified):
                if isinstance(part, dict):
                    stamp = max(stamp, int(part.get("sentAt", 0) or 0),
                                int(part.get("verifiedAt", 0) or 0))
            # A node with no time at all is old by definition; a node we cannot date is
            # left alone rather than guessed at.
            if not stamp:
                continue
            if stamp < cutoff:
                try:
                    rtdb.reference(f"pending/{key}").delete()
                    removed += 1
                except Exception:
                    pass
    except Exception as exc:
        print(f"[signup] could not sweep pending nodes: {exc}", flush=True)
    return removed

def _decode_words(text: str) -> str:
    """Turn =?UTF-8?B?...?= back into words.

    A mail whose subject or body arrives encoded was stored encoded, so the mailbox showed
    base64 to the person. This is the one place that undoes it.
    """
    if not text or "=?" not in text:
        return text
    try:
        from email.header import decode_header, make_header
        return str(make_header(decode_header(text)))
    except Exception:
        return text

def _decode_transfer(text: str, encoding: str = "") -> str:
    """Undo base64 or quoted-printable, when the part said it was one of those."""
    enc = (encoding or "").lower()
    if not text:
        return text
    try:
        if enc == "base64":
            import base64
            raw = "".join(text.split())
            return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
        if enc == "quoted-printable":
            import quopri
            return quopri.decodestring(text.encode("utf-8", "replace")).decode("utf-8", "replace")
    except Exception:
        return text
    return text

def rtdb_safe_key(text: str) -> str:
    return text.strip().lower().replace(".", ",")

def pending_path(uid: str, tail: str = "") -> str:
    """A signup that has not become an account yet: the code and the verified flag.

    It cannot live under users/, because writing there is what makes an account exist.
    One branch, two keys, deleted the moment the mailbox is created.
    """
    return f"pending/{user_node(uid)}" + (f"/{tail}" if tail else "")

def under_user(uid: str, tail: str) -> str:
    """Any record that belongs to a person lives in that person's own folder."""
    return f"{profile_path(uid)}/{tail}"

def push_path(uid: str, tail: str = "") -> str:
    """Everything about notifications for one person lives in their own folder."""
    return f"{profile_path(uid)}/push" + (f"/{tail}" if tail else "")

def _maybe_vacation_reply(uid: str, to_email: str, sender_email: str, subject: str, profile: dict) -> None:
    """One polite answer to a person, once a day, while they are away."""
    vacation = (profile or {}).get("vacation") or {}
    if not isinstance(vacation, dict) or not vacation.get("on"):
        return
    sender = (sender_email or "").strip().lower()
    if "@" not in sender or sender == to_email:
        return
    # Never answer a machine: a bounce or another out of office must not start a loop.
    local = sender.split("@")[0]
    if local in ("no-reply", "noreply", "mailer-daemon", "postmaster", "bounce", "notifications"):
        return
    if sender.endswith(f"@{DOMAIN_NAME}") and str(subject or "").lower().startswith("out of office"):
        return
    today = datetime.now(timezone.utc).date().isoformat()
    key = hashlib.sha256(f"{sender}|{today}".encode("utf-8")).hexdigest()[:24]
    ref = own_ref(uid, f"vacationReplied/{key}")
    if ref.get():
        return
    ref.set({"to": sender, "at": datetime.now(timezone.utc).isoformat()})

    words = str(vacation.get("message") or "").strip() or "I am away right now and will reply when I am back."
    until = str(vacation.get("until") or "").strip()
    if until:
        words += f"\n\nBack on {until}."
    try:
        send_via_brevo("Eyemail", to_email, sender, "Out of office", words)
    except Exception as error:
        print(f"[vacation] could not answer {sender}: {error}", flush=True)

def _log_activity(uid: str, kind: str, detail: str = "") -> None:
    """One line about what happened in this mailbox, kept short and never the content.

    A kind and a time only: who it was with is the detail, and a subject or a body is never
    written here, so an owner can see activity without reading anyone's mail.
    """
    try:
        today = datetime.now(timezone.utc).date().isoformat()
        ref = own_ref(uid, "activity")
        stamp = datetime.now(timezone.utc).isoformat()
        ref.child("recent").push({"kind": kind, "detail": (detail or "")[:120], "at": stamp})
        counters = ref.child(f"days/{today}").get() or {}
        if not isinstance(counters, dict):
            counters = {}
        counters[kind] = int(counters.get(kind, 0) or 0) + 1
        counters["last"] = stamp
        ref.child(f"days/{today}").set(counters)
        # Keep the tail small: a mailbox can be busy for years.
        recent = ref.child("recent").get() or {}
        if isinstance(recent, dict) and len(recent) > 60:
            for key in sorted(recent.keys())[:len(recent) - 60]:
                ref.child(f"recent/{key}").delete()
    except Exception as error:
        print(f"[activity] not recorded for {uid}: {error}", flush=True)

def usage_path(uid: str, tail: str = "") -> str:
    """Daily counts and rate counters belong to the person they count."""
    return f"{profile_path(uid)}/usage" + (f"/{tail}" if tail else "")

def user_node(uid: str) -> str:
    """Realtime Database keys cannot contain dots, so users/<email> is stored as
    users/<email with , instead of .>. The uid itself stays the plain address."""
    return rtdb_safe_key(uid)

def tree_of(uid: str) -> str:
    address = str(uid or "").lower()
    if "@" in address and address.split("@", 1)[1] != DOMAIN_NAME:
        return "business"
    return "personal"

def domain_of(uid: str) -> str:
    address = str(uid or "").lower()
    return address.split("@", 1)[1] if "@" in address else ""

def profile_path(uid: str) -> str:
    """Where a person's record really lives."""
    if tree_of(uid) == "business":
        return f"business/{rtdb_safe_key(domain_of(uid))}/accounts/{_safe_address(uid)}"
    return f"personal/{_safe_address(uid)}"

def panel_path(uid: str) -> str:
    """A panel account with no domain yet waits here, in the business tree, not among the
    personal mailboxes. It moves to business/<domain>/owner the moment a domain is added."""
    return f"business/unclaimed/accounts/{_safe_address(uid)}"

def profile_ref(uid: str):
    return rtdb.reference(profile_path(uid))

def root_path(uid: str) -> str:
    """Where this person's folder really is.

    An address on our own domain lives under personal/, unless the panel was switched on
    for it, in which case its record is in the business tree and everything else must
    follow it there. One answer, so nothing is written in two places.
    """
    if rtdb.reference(panel_path(uid)).get() is not None:
        return panel_path(uid)
    return profile_path(uid)

def own_path(uid: str, tail: str) -> str:
    """A thing that belongs to one person, inside that person's own folder."""
    return f"{root_path(uid)}/{tail}"

def own_ref(uid: str, tail: str = ""):
    return rtdb.reference(own_path(uid, tail) if tail else root_path(uid))

def door_ref(uid: str):
    return rtdb.reference(f"users/{user_node(uid)}")

def read_profile(uid: str) -> dict:
    """The record, from its own tree.

    In order: the tree the address belongs to, then the panel's waiting room, then the old
    flat node, so an account that has not been moved yet still answers.
    """
    for path in (profile_path(uid), panel_path(uid), f"users/{user_node(uid)}"):
        found = rtdb.reference(path).get()
        if not isinstance(found, dict):
            continue
        # New shape: the person's details under profile/, their other things beside it.
        nested = found.get("profile")
        if isinstance(nested, dict):
            return nested
        return found
    return {}

def write_profile(uid: str, data: dict):
    rtdb.reference(root_path(uid)).child("profile").set(data)
    # The door: enough to find the record, and nothing about the person beyond the address.
    door_ref(uid).set({
        "email": str(uid).lower(),
        "tree": tree_of(uid),
        "domain": domain_of(uid) if tree_of(uid) == "business" else "",
    })

def resolve_uid(value) -> str:
    """usernames/<name> now holds only the uid string; older entries held a dict."""
    if isinstance(value, str):
        return value.strip().lower()
    if isinstance(value, dict):
        return str(value.get("uid") or "").strip().lower()
    return ""

def send_via_brevo(sender_name: str, sender_email: str, to_email: str, subject: str, body: str,
                   cc: List[str] | None = None, bcc: List[str] | None = None,
                   attachments: List[dict] | None = None):
    """The one door every mail goes through.

    Amazon carries it when the keys are on the server, Brevo until then. Callers never
    choose, so the switch is a setting and not a code change.
    """
    if ses.provider() == "ses":
        return ses.send(sender_name, sender_email, to_email, subject, body, cc, bcc,
                         attachments=attachments)
    if not BREVO_API_KEY:
        raise HTTPException(status_code=500, detail="BREVO_API_KEY is not configured on server.")
    brevo_payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "textContent": body,
    }
    if cc:
        brevo_payload["cc"] = [{"email": addr} for addr in cc]
    if bcc:
        brevo_payload["bcc"] = [{"email": addr} for addr in bcc]
    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json",
    }
    resp = requests.post("https://api.brevo.com/v3/smtp/email", json=brevo_payload, headers=headers, timeout=15)
    if resp.status_code not in (200, 201, 202):
        # The provider's own words are for the log, not for the person sending mail: they
        # carry ids and field names that mean nothing to them.
        print(f"[send] brevo refused {resp.status_code}: {resp.text[:400]}", flush=True)
        raise HTTPException(
            status_code=502,
            detail="The mail could not be handed to the sending service. Try again in a moment.",
        )

class RateLimited(Exception):
    """Raised inside a transaction to abort a write when a limit is reached."""

    def __init__(self, retry_after_seconds: int):
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        super().__init__("rate limited")

def _counter_bump(ref, bump):
    """Read, change and write one counter document without losing a concurrent hit."""
    transaction = fs_db.transaction()

    @firestore.transactional
    def run(tr):
        snapshot = ref.get(transaction=tr)
        current = (snapshot.to_dict() or {}) if snapshot.exists else {}
        tr.set(ref, bump(current))

    run(transaction)


def take_slot(path: str, max_count: int, window_seconds: int) -> None:
    """Count one request in the current window, atomically, or refuse it.

    The counter lives at `path` as {windowStart, count}. The transaction is what
    makes it safe: two requests arriving together cannot both read the same
    count and both write count+1.
    """
    now = int(time.time())
    window_start = now - (now % window_seconds)
    ref = fs_db.collection("limits").document(rtdb_safe_key(path))

    def bump(current):
        current = current or {}
        if int(current.get("windowStart", 0)) != window_start:
            return {"windowStart": window_start, "count": 1}
        count = int(current.get("count", 0))
        if count >= max_count:
            raise RateLimited(window_start + window_seconds - now)
        return {"windowStart": window_start, "count": count + 1}

    try:
        _counter_bump(ref, bump)
    except RateLimited as limited:
        raise HTTPException(
            status_code=429,
            detail=(f"Free plan: a short pause between sends. Try again in "
                    f"{limited.retry_after_seconds}s. This keeps one account from flooding another."),
        )
    except Exception:
        # A counter that cannot be written must not take the service down.
        print(f"[limit] could not record {path}", flush=True)

def count_daily(path: str, daily_limit: int, dry_run: bool = False) -> int:
    """Check the day's counter, or add one to it. dry_run asks without counting."""
    ref = fs_db.collection("limits").document(rtdb_safe_key(path))

    def bump(current):
        current = current or {}
        used = int(current.get("externalSent", 0))
        if used >= daily_limit:
            raise RateLimited(60)
        return {"externalSent": used + (0 if dry_run else 1)}

    try:
        _counter_bump(ref, bump)
    except RateLimited:
        raise HTTPException(
            status_code=429,
            detail=(f"Free plan: {daily_limit} outside mails a day. The limit exists to keep the "
                    f"service clear of spam and abuse, not because mail is short."),
        )
    except Exception:
        print(f"[limit] could not record {path}", flush=True)
    return 0

def prune_daily(uid: str, keep_days: int = 7) -> None:
    """Drop day counters older than a week.

    Each day wrote one node under usage/daily and nothing ever removed them, so a mailbox
    that lives for years collected a node per day for every day it existed. The counters
    are only read for today, so the rest is weight with no purpose.
    """
    try:
        parent = rtdb.reference(usage_path(uid, "daily"))
        data = parent.get() or {}
        if not isinstance(data, dict) or len(data) <= keep_days:
            return
        cutoff = (datetime.now(timezone.utc) - timedelta(days=keep_days)).strftime("%Y-%m-%d")
        for key in list(data.keys()):
            # Only keys that are a date are counters; anything else is left alone.
            if len(key) == 10 and key[4] == "-" and key < cutoff:
                try:
                    rtdb.reference(usage_path(uid, f"daily/{key}")).delete()
                except Exception:
                    pass
    except Exception as exc:
        print(f"[limit] could not prune daily counters for {uid}: {exc}", flush=True)

SPAM_WORDS = (
    "viagra", "casino", "lottery", "you have won", "claim your prize", "crypto giveaway",
    "work from home", "100% free", "risk free", "act now", "limited time offer",
    "click here to claim", "wire transfer", "inheritance", "bitcoin investment",
    "no credit check", "guaranteed loan", "make money fast", "unclaimed funds",
)

SPAM_THRESHOLD = 3

def spam_score(subject: str, body: str) -> tuple:
    """A deliberately simple first filter: (score, reasons).

    It reads the subject and body only, because the worker hands us plain text.
    It is a net for obvious junk, not a spam engine.
    """
    subject = subject or ""
    text = f"{subject}\n{body or ''}".lower()
    score = 0
    reasons = []

    for word in SPAM_WORDS:
        if word in text:
            score += 1
            reasons.append(f"phrase:{word}")

    links = len(re.findall(r"https?://", text))
    if links >= 5:
        score += 2
        reasons.append(f"links:{links}")

    if re.search(r"\b(free|winner|urgent|guaranteed)\b", subject.lower()):
        score += 1
        reasons.append("subject-claim")

    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(1 for c in letters if c.isupper()) / len(letters) > 0.7:
        score += 1
        reasons.append("shouting")

    if subject.count("!") >= 2:
        score += 1
        reasons.append("exclaim")

    return score, reasons

def storage_state(profile: dict) -> tuple:
    """(used, limit, is_full) for a profile node.

    The plan decides the ceiling. A stored limit that disagrees with the plan is ignored
    rather than trusted, so a plan change is one field and never a stale number.
    """
    profile = profile or {}
    used = int(profile.get("storageUsedBytes", 0) or 0)
    limit = plan_storage_bytes(profile.get("plan", "free"))
    return used, limit, used >= limit

def mask_email(addr: str) -> str:
    if "@" not in addr:
        return addr
    local, dom = addr.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{dom}"

def purge_old_trash(uid: str, days: int = 30, max_docs: int = 25) -> int:
    """Delete Trash mail older than `days`. Runs a slice at a time, on read."""
    cutoff = datetime.now(timezone.utc).timestamp() - days * 86400
    removed = 0
    freed = 0
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        for doc in coll.where("folder", "==", "trash").stream():
            data = doc.to_dict() or {}
            # The 30 days start when the mail went into Trash, not when it arrived. Using
            # the arrival time deleted a mail trashed today because it was received last
            # month, which is not what the Terms promise.
            stamp = data.get("trashedAt")
            if not stamp:
                # Nothing says when it was trashed, so nothing is deleted early.
                continue
            try:
                when = datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if when < cutoff:
                # The space comes back too, or a mailbox fills up with mail that no longer
                # exists and nothing can free it.
                freed += len((data.get("body") or "").encode()) + len((data.get("subject") or "").encode()) + 256
                # A purged mail's files go too, and their size comes back with the rest.
                for item in (data.get("attachments") or []):
                    if isinstance(item, dict):
                        freed += int(item.get("size") or 0)
                        key = str(item.get("key") or "")
                        if key:
                            r2_delete(key)
                doc.reference.delete()
                removed += 1
                if removed >= max_docs:
                    break
    except Exception as error:
        print(f"[trash] purge skipped for {uid}: {error}", flush=True)

    if freed:
        try:
            # The counter lives on the app item now, so the purge gives the space back there.
            storage_add(uid, -freed)
        except Exception as error:
            print(f"[trash] could not return the space for {uid}: {error}", flush=True)
        try:
            user_ref = rtdb.reference(f"users/{user_node(uid)}")
            current = int((user_ref.get() or {}).get("storageUsedBytes", 0))
            user_ref.update({"storageUsedBytes": max(0, current - freed)})
            # The company pool is the sum of its people, so it goes down with them.
            company = str((read_profile(uid) or {}).get("orgDomain") or "")
            if company:
                _org_ref(company, "storage/usedBytes").transaction(
                    lambda now: max(0, int(now or 0) - int(freed))
                )
                _org_ref(company, f"members/{rtdb_safe_key(uid)}/usedBytes").transaction(
                    lambda now: max(0, int(now or 0) - int(freed))
                )
        except Exception as error:
            print(f"[trash] storage not released for {uid}: {error}", flush=True)
    return removed

def _release_account_extras(uid: str):
    """Everything that pointed at this account, removed with it.

    A connector token is a live key. Left behind, it keeps answering for an account that no
    longer exists, which is worse than a dead one. A domain claim is a lock: left behind, the
    domain can never be added again, by anyone.
    """
    released = {"tokens": 0, "domains": 0}

    # Connector tokens, found by the account they belong to.
    try:
        tokens = rtdb.reference("mcp_tokens").get() or {}
        if isinstance(tokens, dict):
            for key, entry in list(tokens.items()):
                if isinstance(entry, dict) and str(entry.get("uid") or "") == uid:
                    rtdb.reference(f"mcp_tokens/{key}").delete()
                    released["tokens"] += 1
    except Exception as error:
        print(f"[account] token release failed uid={uid} {error}", flush=True)

    # Domains this person claimed, from the copy inside their own node.
    try:
        mine = own_ref(uid, "domains").get() or {}
        if isinstance(mine, dict):
            for safe_dom, record in list(mine.items()):
                shared = rtdb.reference(f"domains/{safe_dom}").get()
                owner = (shared or {}).get("ownerUid") if isinstance(shared, dict) else None
                if owner in (None, uid):
                    rtdb.reference(f"domains/{safe_dom}").delete()
                    if ses.configured():
                        ses.delete_identity(str((record or {}).get("domain") or safe_dom))
                    released["domains"] += 1
    except Exception as error:
        print(f"[account] domain release failed uid={uid} {error}", flush=True)

    return released

class ResetRequest(BaseModel):
    token: str = ""
    password: str = ""

def _org_key(domain: str) -> str:
    return rtdb_safe_key(str(domain or "").strip().lower())

def _org_ref(domain: str, tail: str = ""):
    key = _org_key(domain)
    return rtdb.reference(f"orgs/{key}" + (f"/{tail}" if tail else ""))

def _org_for_uid(uid: str) -> dict:
    """The org this account belongs to, or an empty dict for a personal mailbox."""
    profile = read_profile(uid)
    if str(profile.get("accountType") or "personal").lower() != "business":
        return {}
    domain = str(profile.get("orgDomain") or "")
    if not domain:
        # The domain node is read directly, because it is its own branch, not a field.
        saved = own_ref(uid, "domains").get() or {}
        if isinstance(saved, dict):
            for row in saved.values():
                if isinstance(row, dict) and row.get("domain"):
                    domain = str(row["domain"]).lower()
                    break
    if not domain:
        return {}
    org = _org_ref(domain).get() or {}
    if not isinstance(org, dict):
        return {}
    org["domain"] = domain
    return org

def _org_ensure(domain: str, owner_uid: str) -> dict:
    """Make the org if it is not there yet, and never overwrite a real one."""
    ref = _org_ref(domain)
    current = ref.get()
    if isinstance(current, dict) and current.get("ownerUid"):
        return current
    now_iso = datetime.now(timezone.utc).isoformat()
    pool = {
        "domain": domain,
        "ownerUid": owner_uid,
        "plan": "pending",
        "createdAt": now_iso,
        "storage": {
            "limitBytes": PLAN_STORAGE_BYTES.get("basic", FREE_STORAGE_LIMIT_BYTES),
            "usedBytes": 0,
        },
        "members": {
            rtdb_safe_key(owner_uid): {
                "address": owner_uid,
                "role": "owner",
                "status": "active",
                "usedBytes": 0,
                "addedAt": now_iso,
            }
        },
    }
    ref.set(pool)
    return pool

def _org_add_used(domain: str, address: str, size_bytes: int) -> None:
    """Count one mail against the company pool, and against the person's share of it."""
    if not domain or size_bytes <= 0:
        return
    try:
        pool_ref = _org_ref(domain, "storage/usedBytes")
        pool_ref.transaction(lambda current: max(0, int(current or 0) + int(size_bytes)))
        share_ref = _org_ref(domain, f"members/{rtdb_safe_key(address)}/usedBytes")
        share_ref.transaction(lambda current: max(0, int(current or 0) + int(size_bytes)))
    except Exception as error:
        print(f"[org] could not count {size_bytes} bytes for {address}: {error}", flush=True)

class OrgMemberRequest(BaseModel):
    address: str = ""

class MemberStateRequest(BaseModel):
    state: str = ""          # "suspended" or "active", the whole mailbox
    incoming: bool | None = None   # mail in, on its own
    outgoing: bool | None = None   # mail out, on its own

def _admin_scope(user):
    """Who is asking, and how much they may see.

    The platform's own account sees every company. A business owner sees only his own. The
    two are told apart by one flag, and neither can open a mailbox.
    """
    uid = user["uid"]
    profile = read_profile(uid)
    owner = rtdb.reference(f"business/{rtdb_safe_key(domain_of(uid))}/owner").get() if domain_of(uid) else None
    if isinstance(owner, dict) and str(owner.get("uid") or "") == uid:
        return {"kind": "owner", "uid": uid, "domain": domain_of(uid)}
    if profile.get("platform") is True:
        return {"kind": "platform", "uid": uid, "domain": ""}
    if profile.get("admin"):
        # A panel account with no domain yet: it sees nothing until it adds one.
        return {"kind": "owner", "uid": uid, "domain": str(profile.get("panelDomain") or "")}
    org = _org_for_uid(uid)
    if org and str(org.get("ownerUid") or "") == uid:
        return {"kind": "owner", "uid": uid, "domain": str(org.get("domain") or "")}
    raise HTTPException(status_code=403, detail="Not an admin account.")

def _require_admin(user):
    return _admin_scope(user)["uid"]

class AdminSignupRequest(BaseModel):
    name: str = ""
    domain: str
    recovery_email: EmailStr
    password: str

class GroupRequest(BaseModel):
    address: str = ""
    members: list[str] = []

def _group_lookup(address: str):
    """The people behind a group address, or an empty list."""
    address = (address or "").strip().lower()
    if "@" not in address:
        return []
    domain = address.split("@")[-1]
    stored = rtdb.reference(f"orgs/{rtdb_safe_key(domain)}/groups/{_group_key(address)}").get()
    if not isinstance(stored, dict):
        return []
    return [m for m in (stored.get("members") or []) if isinstance(m, str) and "@" in m]

def _fan_out_group(group_address: str, members: list, data: dict, sender_email: str,
                   sender_name: str, subject: str, body: str) -> None:
    """Hand one copy of the mail to each person in the group.

    Each copy goes through the same inbound road, so the duplicate check, the storage
    counter, the spam score and the notification all behave exactly as they do for mail
    sent to one person.
    """
    for member in members:
        try:
            requests.post(
                f"{CONNECTOR_BASE_URL}/webhook/inbound",
                headers={"X-Webhook-Secret": WEBHOOK_SECRET, "Content-Type": "application/json"},
                json={
                    "from": sender_email,
                    "to": member,
                    "subject": subject,
                    "text": body,
                    "raw": data.get("raw", ""),
                    "messageId": f"{data.get('messageId', '')}|{member}",
                },
                timeout=15,
            )
        except Exception as error:
            print(f"[group] could not deliver {group_address} to {member}: {error}", flush=True)

def _group_key(address: str) -> str:
    return rtdb_safe_key((address or "").strip().lower())

class BlockRequest(BaseModel):
    value: str = ""

def _block_entries(domain: str) -> dict:
    stored = _org_ref(domain, "blocked").get() or {}
    return stored if isinstance(stored, dict) else {}

def _blocked_reason(domain: str, sender_email: str) -> str:
    """Why this sender is not allowed in, or an empty string.

    Two kinds: one address, or a whole domain. A domain also covers every address under it,
    which is what an owner means when they block a sender's company.
    """
    sender = (sender_email or "").strip().lower()
    if "@" not in sender:
        return ""
    entries = _block_entries(domain)
    if sender in entries:
        return f"{sender} is blocked by this company."
    sender_domain = sender.split("@")[-1]
    if sender_domain in entries:
        return f"{sender_domain} is blocked by this company."
    return ""

class AliasRequest(BaseModel):
    alias: str = ""

class VacationRequest(BaseModel):
    on: bool = False
    message: str = ""
    until: str = ""

class PolicyRequest(BaseModel):
    scope: str = ""            # "anyone" or "internal"
    outsideLimit: int | None = None

class SecurityRequest(BaseModel):
    minLength: int | None = None
    needNumber: bool | None = None
    needSymbol: bool | None = None
    requireCode: bool | None = None

class SignInCodeRequest(BaseModel):
    address: str = ""

class SignInVerifyRequest(BaseModel):
    address: str = ""
    code: str = ""

class ImportRequest(BaseModel):
    addresses: list[str] = []

class CatchAllRequest(BaseModel):
    address: str = ""

class SignatureRequest(BaseModel):
    text: str = ""

class RemoveDomainRequest(BaseModel):
    domain: str = ""

class DomainCheckRequest(BaseModel):
    domain: str

def dns_lookup(kind: str, name: str) -> list:
    """Answers of one DNS record type, or an empty list when the name has none."""
    try:
        import dns.resolver  # provided by dnspython
    except Exception:
        return []
    try:
        answers = dns.resolver.resolve(name, kind, lifetime=5)
        out = []
        for answer in answers:
            if kind == "MX":
                out.append(str(answer.exchange).rstrip(".").lower())
            else:
                out.append(str(answer).replace('"', "").strip())
        return out
    except Exception:
        return []

class AddressRequest(BaseModel):
    address: str = ""

def _safe_address(address: str) -> str:
    """One key per address, with the dot written the way the database allows."""
    return rtdb_safe_key(address)

def _address_index_set(address: str, uid: str, kind: str = "mailbox", domain: str = ""):
    address = (address or "").strip().lower()
    if "@" not in address:
        return
    fs_db.collection("addresses").document(_safe_address(address)).set({
        "address": address,
        "uid": uid,
        "kind": kind,
        "domain": domain or address.split("@")[-1],
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })

def _address_index_get(address: str):
    """The account an address belongs to, or None. This is what receiving reads."""
    try:
        found = fs_db.collection("addresses").document(_safe_address(address)).get()
    except Exception as error:
        print(f"[addresses] read failed for {address}: {error}", flush=True)
        return None
    if not found.exists:
        return None
    entry = found.to_dict() or {}
    return str(entry.get("uid") or "") or None

def _address_index_release(uid: str) -> int:
    """Give every address of this account back, so the names can be used again."""
    released = 0
    try:
        mine = own_ref(uid, "addresses").get() or {}
        if isinstance(mine, dict):
            for _key, item in list(mine.items()):
                address = str((item or {}).get("address") or "")
                if address and _address_index_get(address) == uid:
                    fs_db.collection("addresses").document(_safe_address(address)).delete()
                    released += 1
    except Exception as error:
        print(f"[addresses] release failed uid={uid} {error}", flush=True)
    return released

class SesNotification(BaseModel):
    """What Amazon sends when a message reaches the bucket.

    Two shapes arrive in practice: the SNS wrapper (a JSON string in "Message") and the
    plain receipt event. Both are accepted, so a rule can be changed without breaking this.
    """
    Type: str = ""
    Message: str = ""
    receipt: dict = {}
    mail: dict = {}

CONNECTOR_BASE_URL = os.getenv("CONNECTOR_BASE_URL", "https://eyemailmcp.indoworkspace.in").rstrip("/")

VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "").strip()

VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY", "").strip()

VAPID_SUBJECT = os.getenv("VAPID_SUBJECT", "mailto:hello@eyemail.in").strip()

class PushSubscriptionRequest(BaseModel):
    endpoint: str
    p256dh: str
    auth: str

def push_enabled() -> bool:
    return bool(VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY)

def _push_key(uid: str) -> str:
    return hashlib.sha256(uid.encode("utf-8")).hexdigest()[:32]

def push_doc(uid: str):
    return fs_db.collection("push").document(_push_key(uid))


def push_load(uid: str) -> dict:
    """Every device this account told us about: web subscriptions, phone tokens, the last one."""
    try:
        found = push_doc(uid).get()
    except Exception as error:
        print(f"[push] read failed for {uid}: {error}", flush=True)
        return {"web": {}, "fcm": {}, "last": {}}
    data = (found.to_dict() or {}) if found.exists else {}
    return {
        "web": data.get("web") or {},
        "fcm": data.get("fcm") or {},
        "last": data.get("last") or {},
    }


def push_save(uid: str, data: dict):
    push_doc(uid).set({
        "web": data.get("web") or {},
        "fcm": data.get("fcm") or {},
        "last": data.get("last") or {},
    })


def send_web_push(uid: str, title: str, body: str, url: str = "/app.html") -> int:
    """One notification to every browser this account subscribed. Returns how many went."""
    if not push_enabled():
        return 0
    try:
        from pywebpush import webpush, WebPushException
    except Exception:
        return 0

    node = user_node(uid)
    stored = push_load(uid)["web"]
    if not isinstance(stored, dict) or not stored:
        return 0

    icon = "https://eyemail.indoworkspace.in/branding/app-icons/eyemail-192.png"
    payload = _json.dumps({
        "title": title,
        "body": body,
        "url": url,
        "icon": icon,
        "badge": "https://eyemail.indoworkspace.in/branding/app-icons/eyemail-96.png",
    })
    sent = 0
    for key, sub in list(stored.items()):
        if not isinstance(sub, dict):
            continue
        info = {
            "endpoint": sub.get("endpoint", ""),
            "keys": {"p256dh": sub.get("p256dh", ""), "auth": sub.get("auth", "")},
        }
        if not info["endpoint"] or not info["keys"]["p256dh"]:
            continue
        try:
            webpush(
                subscription_info=info,
                data=payload,
                vapid_private_key=VAPID_PRIVATE_KEY,
                vapid_claims={"sub": VAPID_SUBJECT},
            )
            sent += 1
        except WebPushException as exc:
            # 404 or 410 means the browser threw the subscription away; stop keeping it.
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (404, 410):
                try:
                    held = push_load(uid)
                    held["web"].pop(key, None)
                    push_save(uid, held)
                except Exception:
                    pass
        except Exception:
            continue
    return sent

class FcmTokenRequest(BaseModel):
    token: str

def send_fcm(uid: str, title: str, body: str, mail_id: str = "") -> int:
    """One notification to every phone this account registered. Returns how many went."""
    if messaging is None:
        return 0
    tokens = push_load(uid)["fcm"]
    if not isinstance(tokens, dict) or not tokens:
        return 0
    sent = 0
    for key, token in list(tokens.items()):
        if not isinstance(token, str) or not token:
            continue
        try:
            messaging.send(
                messaging.Message(
                    token=token,
                    # Both, on purpose. The notification block is what the system draws
                    # when the app is closed, and it names our channel so it cannot be
                    # hidden in a channel nobody chose. The data copy is what the app
                    # draws when it is open. The app never draws twice.
                    notification=messaging.Notification(title=title, body=body),
                    data={"title": title, "body": body, **({"mailId": mail_id} if mail_id else {})},
                    android=messaging.AndroidConfig(
                        priority="high",
                        ttl=86400,
                        collapse_key="eyemail_mail",
                        notification=messaging.AndroidNotification(
                            channel_id="eyemail_mail",
                            icon="ic_stat_mail",
                            tag="eyemail_mail",
                        ),
                    ),
                )
            )
            sent += 1
        except Exception as exc:
            text = str(exc)
            # A token the phone threw away should not be kept forever.
            if "not registered" in text.lower() or "invalid" in text.lower():
                try:
                    held = push_load(uid)
                    held["fcm"].pop(key, None)
                    push_save(uid, held)
                except Exception:
                    pass
    return sent

from mcp import oauth as mcp_oauth

class OAuthRegisterRequest(BaseModel):
    client_name: str = ""
    redirect_uris: List[str] = []

class OAuthAuthorizeRequest(BaseModel):
    client_id: str = ""
    redirect_uri: str = ""
    state: str = ""
    allow: bool = True
    code_challenge: str = ""
    code_challenge_method: str = "S256"

class OAuthTokenRequest(BaseModel):
    grant_type: str = "authorization_code"
    code: str = ""
    client_id: str = ""
    redirect_uri: str = ""
    code_verifier: str = ""
    refresh_token: str = ""

class OAuthRevokeRequest(BaseModel):
    token: str = ""

ALLOW_PAGE_URL = os.environ.get(
    "ALLOW_PAGE_URL", "https://eyemail.indoworkspace.in/connector/allow/"
).rstrip("/")

def _oauth_note(client_id: str, step: str, ok: bool, detail: str = ""):
    """Every step of every sign in, in one list, so a failure can be read and not guessed.

    A platform registers a fresh client each time, so a record kept only per client cannot be
    found afterwards. This keeps the last forty steps in one place.
    """
    entry = {
        "client": str(client_id)[:40],
        "step": step,
        "ok": bool(ok),
        "detail": str(detail)[:120],
        "at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        rtdb.reference("mcp_oauth_log/_recent").push(entry)
        if client_id:
            rtdb.reference(f"mcp_oauth_log/by_client/{client_id}").update(entry)
    except Exception:
        pass

def _oauth_base() -> str:
    return str(CONNECTOR_BASE_URL or "").rstrip("/")

# ---------- the connector's OAuth records ----------
# These lived in Realtime Database. They live in Firestore now, in three collections whose
# document id is the hash of the token, so the raw secret is never written down.

def oauth_get(kind: str, key: str):
    try:
        found = fs_db.collection(kind).document(key).get()
    except Exception as error:
        print(f"[oauth] read {kind} failed: {error}", flush=True)
        return None
    return (found.to_dict() or {}) if found.exists else None


def oauth_set(kind: str, key: str, data: dict):
    fs_db.collection(kind).document(key).set(data)


def oauth_del(kind: str, key: str):
    try:
        fs_db.collection(kind).document(key).delete()
    except Exception:
        pass


def _oauth_uid_for(token: str):
    """The person behind an OAuth token, or None. Only the hash is looked up."""
    if not token or len(token) < 20:
        return None
    entry = oauth_get("mcp_oauth_tokens", mcp_oauth.hash_token(token))
    if not isinstance(entry, dict):
        return None
    if mcp_oauth.is_expired(entry.get("expiresAt")):
        return None
    return str(entry.get("uid") or "") or None

async def _oauth_payload(request: Request) -> dict:
    """Read a token request whatever shape it arrives in.

    The specification says a form, and one client sent something else, which arrived empty and
    was then refused for a missing code. Reading the raw body and trying the shapes in turn is
    the only way to be sure, and the content type is kept so a failure can be read.
    """
    ctype = (request.headers.get("content-type") or "").lower()
    try:
        raw_bytes = await request.body()
    except Exception:
        raw_bytes = b""
    text = raw_bytes.decode("utf-8", "replace").strip()

    # Some clients put the parameters in the address line instead of the body, and an empty
    # body with everything in the query looked exactly like an empty request to us.
    query = dict(request.query_params)
    if query and not text:
        return query

    if text.startswith("{"):
        try:
            body = _json.loads(text)
            if isinstance(body, dict):
                return body
        except Exception:
            pass

    if text and "=" in text:
        from urllib.parse import parse_qsl
        try:
            return dict(parse_qsl(text, keep_blank_values=True))
        except Exception:
            pass

    try:
        form = await request.form()
        return {k: v for k, v in form.items()}
    except Exception:
        return {}

def _oauth_issue(uid: str, client_id: str):
    access = mcp_oauth.new_secret(32)
    refresh = mcp_oauth.new_secret(32)
    now_iso = datetime.now(timezone.utc).isoformat()
    oauth_set("mcp_oauth_tokens", mcp_oauth.hash_token(access), {
        "uid": uid,
        "clientId": client_id,
        "expiresAt": mcp_oauth.token_expiry(),
        "createdAt": now_iso,
    })
    # The refresh token is a token of its own, so it is looked up the same way. Without this
    # the quiet renewal answered "not valid", which is a sign in that never lasts.
    oauth_set("mcp_oauth_tokens", mcp_oauth.hash_token(refresh), {
        "uid": uid,
        "clientId": client_id,
        "isRefresh": True,
        "expiresAt": mcp_oauth.token_expiry() + mcp_oauth.TOKEN_LIFE_SECONDS,
        "createdAt": now_iso,
    })
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": mcp_oauth.TOKEN_LIFE_SECONDS,
        "refresh_token": refresh,
        "scope": mcp_oauth.SCOPE,
    }

def _purge_orphan_mailbox(key: str, profile: dict, dry: bool) -> dict:
    """Remove a mailbox whose login no longer exists.

    Deleting a person in the Firebase console removes the sign in and nothing else, so the
    mail, the address line and the connector tokens stayed behind for ever. This is what
    makes the console delete a complete one.
    """
    done = {"mail": 0, "addresses": 0, "tokens": 0}
    uid = str(profile.get("uid") or profile.get("email") or key.replace(",", "."))
    if dry:
        return done
    try:
        for doc in fs_db.collection("users").document(uid).collection("emails").stream():
            doc.reference.delete()
            done["mail"] += 1
    except Exception as error:
        print(f"[orphan] mail delete failed uid={uid} {error}", flush=True)
        return done
    try:
        done["addresses"] = _address_index_release(uid)
    except Exception:
        pass
    try:
        _release_account_extras(uid)
    except Exception:
        pass
    try:
        done["tokens"] = _mcp_oauth_purge(uid).get("tokens", 0)
    except Exception:
        pass
    username = str(profile.get("username") or str(profile.get("email", "")).split("@")[0] or "").lower()
    if username:
        try:
            rtdb.reference(f"usernames/{rtdb_safe_key(username)}").delete()
        except Exception:
            pass
    rtdb.reference(f"users/{key}").delete()
    return done

class ContactRequest(BaseModel):
    email: str = ""
    name: str = ""

def _contact_key(email: str) -> str:
    return hashlib.sha1(email.strip().lower().encode()).hexdigest()[:20]

from payments import cashfree as billing

class BillingOrderRequest(BaseModel):
    plan: str = "basic"
    term: str = "monthly"   # monthly, six or yearly
    quantity: int = 0       # only used for extra space, sold by the gigabyte

def _billing_plan_from_amount(amount: float) -> str:
    for plan, price in billing.PLAN_PRICES.items():
        if abs(float(price) - float(amount)) < 0.01:
            return plan
    return ""

from mcp import deps as mcp_deps

from mcp import server as mcp_server

from mcp.auth import Caller, new_token, token_key

def _mcp_mails(uid: str, folder: str, limit: int):
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        rows, _total = mail_store.list_messages(uid, folder, limit)
        return rows
    coll = fs_db.collection("users").document(uid).collection("emails")
    out = []
    for doc in coll.where("folder", "==", folder).stream():
        data = doc.to_dict() or {}
        data["id"] = doc.id
        out.append(data)
    out.sort(key=lambda m: str(m.get("createdAt") or ""), reverse=True)
    return out[:limit]

MCP_SCAN_PAGE = 200

def _mcp_recent(uid: str, page: int = MCP_SCAN_PAGE):
    """The newest mails, a page at a time.

    Searching used to read every mail in the mailbox for one question, which is what made a
    busy app expensive. A page is enough to answer "mail from my bank this month", and it
    costs the same whether the mailbox holds fifty mails or fifty thousand.
    """
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        rows, _total = mail_store.list_messages(uid, "all", page)
        return rows
    coll = fs_db.collection("users").document(uid).collection("emails")
    out = []
    try:
        query = coll.order_by("createdAt", direction="DESCENDING").limit(page)
        for doc in query.stream():
            data = doc.to_dict() or {}
            data["id"] = doc.id
            out.append(data)
        return out
    except Exception:
        # An old mailbox may not have createdAt on every document; fall back to a page.
        for doc in coll.limit(page).stream():
            data = doc.to_dict() or {}
            data["id"] = doc.id
            out.append(data)
        out.sort(key=lambda m: str(m.get("createdAt") or ""), reverse=True)
        return out

def _mcp_search(uid: str, query: str, limit: int):
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        return mail_store.search(uid, query, limit)
    hits = []
    for data in _mcp_recent(uid):
        blob = " ".join(str(data.get(k, "")) for k in ("subject", "body", "from", "fromName", "to")).lower()
        if query in blob:
            hits.append(data)
    return hits[:limit]

def _mcp_mail(uid: str, mail_id: str):
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        mail = mail_store.get_message(uid, mail_id)
        if mail is None:
            return None
        mail["subject"] = _decode_words(str(mail.get("subject") or ""))
        mail["body"] = _decode_words(str(mail.get("body") or ""))
        return mail
    doc = fs_db.collection("users").document(uid).collection("emails").document(mail_id).get()
    if not doc.exists:
        return None
    data = doc.to_dict() or {}
    data["id"] = doc.id
    # A mail stored before the decoding fix still holds its base64. Decode on the way out, so
    # it is read as words and, more important, quoted as words when someone replies to it.
    data["subject"] = _decode_words(str(data.get("subject") or ""))
    data["body"] = _decode_words(str(data.get("body") or ""))
    return data

def _mcp_folder_counts(uid: str):
    """How many mail in each folder.

    Counting used to read every mail in the folder. The database can count without sending
    the documents, so this asks it to, and only falls back to reading when it cannot.
    """
    counts = {}
    coll = fs_db.collection("users").document(uid).collection("emails")
    for folder in ("inbox", "sent", "drafts", "spam", "trash"):
        try:
            total = coll.where("folder", "==", folder).count().get()
            counts[folder] = int(total[0][0].value)
        except Exception:
            try:
                counts[folder] = sum(1 for _ in coll.where("folder", "==", folder).limit(1000).stream())
            except Exception:
                counts[folder] = 0
    return counts

def _draft_bytes(uid: str, page: int = 200) -> int:
    """The space the drafts take.

    Drafts are written by the browser straight to the database, so the running total never
    saw them and a mailbox full of drafts read lighter than it was. This adds them back, and
    it is bounded to a page so it cannot become expensive.
    """
    total = 0
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        for doc in coll.where("folder", "==", "drafts").limit(page).stream():
            data = doc.to_dict() or {}
            total += len(str(data.get("body") or "").encode())
            total += len(str(data.get("subject") or "").encode()) + 256
    except Exception as exc:
        print(f"[storage] drafts not counted for {uid}: {exc}", flush=True)
    return total

def _mcp_storage(uid: str):
    profile = mailbox_profile(uid, "personal")
    used, limit, full = storage_state(profile)
    used += _draft_bytes(uid)
    return used, limit, used >= limit

def _clean_outgoing(body: str) -> str:
    """Nothing encoded leaves this mailbox.

    A reply that quotes an old mail would otherwise carry its base64 to the person receiving
    it, which is what happened. This is the last gate before anything is sent.
    """
    text = _decode_words(body or "")
    # A block of pure base64 is the quoted original, and it can be decoded whole.
    for marker in ("---------- Original ----------",):
        if marker in text:
            head, tail = text.split(marker, 1)
            plain = _decode_transfer(tail.strip(), "base64")
            if plain and plain.isprintable():
                return f"{head.rstrip()}\n\n{marker}\n{plain.strip()}\n"
    return text

def _mcp_send_now(uid: str, to: str, subject: str, body: str):
    """Send it the way the mailbox would, and keep a copy in Sent.

    Answers (True, "") when it left, and (False, reason) when it did not, so the app can
    tell the person what went wrong instead of guessing.
    """
    # The address comes from Indo Account: the local record is empty since Realtime
    # Database went, and an empty sender is what made SES answer "Invalid email address".
    profile = mailbox_profile(uid, "personal")
    sender_email = str(profile.get("email", "")).lower()
    sender_name = profile.get("name") or sender_email.split("@")[0]
    if not sender_email:
        return False, "This account has no sending address on record."
    used, limit, full = storage_state(profile)
    if full:
        return False, "The mailbox is full, so the mail was not sent. Free some space first."
    body = _clean_outgoing(body)
    try:
        send_via_brevo(sender_name, sender_email, to, subject, body)
    except Exception as exc:
        print(f"[mcp] send failed for {sender_email}: {exc}", flush=True)
        detail = str(exc)[:200]
        return False, f"The mail provider refused the message: {detail}"

    now_iso = datetime.now(timezone.utc).isoformat()
    fs_db.collection("users").document(uid).collection("emails").add({
        "from": sender_email, "fromName": sender_name, "to": to,
        "cc": [], "ccText": "", "subject": subject, "body": body,
        "snippet": re.sub(r"\s+", " ", body)[:120],
        "folder": "sent", "read": True, "starred": False,
        "timestamp": firestore.SERVER_TIMESTAMP, "createdAt": now_iso,
        "sentBy": "connected app",
    })
    size = len(body.encode()) + len(subject.encode()) + 256
    storage_add(uid, size)
    company = str((read_profile(uid) or {}).get("orgDomain") or "")
    if company:
        _org_add_used(company, uid, size)
    return True, ""

def _mcp_draft(uid: str, to: str, subject: str, body: str):
    """Keep the mail as a draft, so a failed send never loses the words."""
    profile = mailbox_profile(uid, "personal")
    now_iso = datetime.now(timezone.utc).isoformat()
    ref = fs_db.collection("users").document(uid).collection("emails").add({
        "from": profile.get("email", ""),
        "fromName": profile.get("name", ""),
        "to": to,
        "cc": [], "ccText": "",
        "subject": subject,
        "body": body,
        "snippet": re.sub(r"\s+", " ", body)[:120],
        "folder": "drafts",
        "read": True,
        "starred": False,
        "timestamp": firestore.SERVER_TIMESTAMP,
        "createdAt": now_iso,
        "updatedAt": now_iso,
        "preparedBy": "connected app",
    })
    # Nothing is queued. A mail that could not be sent sits in Drafts like any other draft,
    # and the person can send it from there. There is no second place to look.
    return True

mcp_deps.fs_db = fs_db

mcp_deps.rtdb = rtdb

mcp_deps.user_node = user_node

mcp_deps.storage_state = storage_state

def _mcp_profile(uid: str):
    # Indo Account answers for the name, the address and the plan: the local record is
    # empty since Realtime Database went, which is why this used to say 0.0 B.
    profile = mailbox_profile(uid, "personal")
    used, limit, _full = storage_state(profile)
    return {
        "name": profile.get("name", ""),
        "email": profile.get("email", ""),
        "plan": profile.get("plan", "free"),
        "usedBytes": used,
        "limitBytes": limit,
    }

def _mcp_move(uid: str, mail_id: str, folder: str):
    """A move, never a delete. The only folder this may reach beyond the usual is Trash."""
    allowed = {"inbox", "sent", "drafts", "spam", "trash"}
    if folder not in allowed:
        return False
    ref = fs_db.collection("users").document(uid).collection("emails").document(mail_id)
    doc = ref.get()
    if not doc.exists:
        return False
    payload = {"folder": folder}
    if folder == "trash":
        payload["trashedAt"] = datetime.now(timezone.utc).isoformat()
    ref.update(payload)
    return True

def _mcp_set_read(uid: str, mail_ids: list, read: bool):
    changed = 0
    for mail_id in mail_ids:
        try:
            fs_db.collection("users").document(uid).collection("emails").document(mail_id).update({"read": bool(read)})
            changed += 1
        except Exception:
            pass
    return changed

def _mcp_labels(uid: str):
    """The label names, kept on the account.

    Collecting them by reading every mail cost one read per mail, every time it was asked.
    The list is written down once and kept up to date when a label is added, so this is a
    single read after the first time.
    """
    stored = rtdb.reference(f"users/{user_node(uid)}/mcp/labels").get()
    if isinstance(stored, dict) and stored:
        return sorted(k for k in stored.keys() if k)

    # First time only: look at one page of mail, and write down what it carries.
    found = set()
    for data in _mcp_recent(uid):
        for label in (data.get("labels") or []):
            found.add(str(label))
    if found:
        try:
            rtdb.reference(f"users/{user_node(uid)}/mcp/labels").set(
                {name: True for name in sorted(found)}
            )
        except Exception:
            pass
    return sorted(found)

def _mcp_add_label(uid: str, mail_id: str, label: str):
    ref = fs_db.collection("users").document(uid).collection("emails").document(mail_id)
    doc = ref.get()
    if not doc.exists:
        return False
    current = (doc.to_dict() or {}).get("labels") or []
    if label not in current:
        current.append(label)
        ref.update({"labels": current})
    # The list on the account follows, so nobody has to read every mail to find it again.
    try:
        rtdb.reference(f"users/{user_node(uid)}/mcp/labels/{label}").set(True)
    except Exception:
        pass
    return True

_MCP_READS = {
    "mails": _mcp_mails,
    "search": _mcp_search,
    "mail": _mcp_mail,
    "folder_counts": _mcp_folder_counts,
    "storage": _mcp_storage,
    "draft": _mcp_draft,
    "profile": _mcp_profile,
    "move": _mcp_move,
    "set_read": _mcp_set_read,
    "labels": _mcp_labels,
    "add_label": _mcp_add_label,
    "send_now": _mcp_send_now,
}

MCP_DAILY_CALLS = int(os.environ.get("MCP_DAILY_CALLS", "500"))

def _mcp_take_call(uid: str) -> bool:
    """Count this call, and say whether it is allowed.

    A connected app can ask a hundred questions in a minute, and every one of them costs
    reads. One day's allowance per person keeps one busy app from spending it for everybody,
    and it is a number the person can be told, not a silent stop.
    """
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ref = fs_db.collection("limits").document(rtdb_safe_key(f"mcp:{uid}:{today}"))

    class _Over(Exception):
        pass

    def bump(current):
        used = int((current or {}).get("calls", 0) or 0) if isinstance(current, dict) else 0
        if used >= MCP_DAILY_CALLS:
            raise _Over()
        return {"calls": used + 1}

    try:
        _counter_bump(ref, bump)
        return True
    except _Over:
        return False
    except Exception:
        # A counter that cannot be written must not stop the feature.
        return True

def _mcp_remember(uid: str, info: dict):
    """Keep the last call, so "it still fails" can be answered with facts."""
    try:
        mcp_set(uid, "lastCall", info)
    except Exception:
        pass

def _mcp_uid_for(token: str):
    if not token or not token.startswith("eym_"):
        return None
    return mcp_token_uid(token)

def _mcp_note_app(uid: str, client_name: str):
    """Remember which app used the address, by the name it gives.

    The person never types a name: the app says who it is when it connects, and that is what
    the list on screen shows. It never refuses a call: a name is a label, not a permission.
    """
    name = (client_name or "").strip()[:40]
    if not name or name.lower() in ("mcp", "unknown", "unknown app", "test"):
        return ""
    key = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or ""
    try:
        # A name is never a reason to refuse a connection, but a revoked one is not written
        # back into the list, or Revoke would undo itself on the app's next call.
        blocked = mcp_get(uid, "blocked", {}) or {}
        if key in blocked:
            return key
        apps = mcp_get(uid, "apps", {}) or {}
        current = apps.get(key) or {}
        now_iso = datetime.now(timezone.utc).isoformat()
        apps[key] = {
            "name": name,
            "firstSeen": current.get("firstSeen") or now_iso,
            "lastUsedAt": now_iso,
            "uses": int(current.get("uses", 0) or 0) + 1,
        }
        mcp_set(uid, "apps", apps)
    except Exception as exc:
        print(f"[mcp] could not note the app: {exc}", flush=True)
    return key

MCP_BROWSER_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Eyemail connector</title>
<style>body{margin:0;background:#eef1f4;color:#101a2b;font:15px/1.6 system-ui,sans-serif}
.w{max-width:520px;margin:60px auto;padding:0 20px}h1{font-size:20px;margin:0 0 10px}
p{color:#4a5a6a;margin:0 0 12px}a{color:#1857b8}</style></head><body><div class="w">
<h1>This is a connector address</h1>
<p>It is meant to be pasted into an assistant, not opened in a browser. Open Eyemail, then
Settings, then Connections, and copy the address from there into the app.</p>
<p>If you were looking for the mailbox, it is at <a href="https://eyemail.indoworkspace.in/app.html">eyemail.in</a>.</p>
</div></body></html>"""

def _wants_a_page(request: Request) -> bool:
    """A browser asks for HTML; a connector asks for JSON. They get different answers."""
    accept = (request.headers.get("accept") or "").lower()
    return "text/html" in accept and "application/json" not in accept

def _mcp_oauth_purge(uid: str, client_id: str = "") -> dict:
    """Delete the sign in records that belong to this account.

    Regenerating the address, or stopping an app, used to leave its codes and tokens behind,
    so the connector nodes filled with entries that could never be used again. A dead token
    in the database is not harmless: it is a key nobody is watching.
    """
    removed = {"codes": 0, "tokens": 0}
    for node, key in (("mcp_oauth_codes", "codes"), ("mcp_oauth_tokens", "tokens")):
        try:
            for doc in fs_db.collection(node).stream():
                entry = doc.to_dict() or {}
                if str(entry.get("uid") or "") != uid:
                    continue
                entry_client = str(entry.get("client_id") or entry.get("clientId") or "")
                if client_id and entry_client != client_id:
                    continue
                doc.reference.delete()
                removed[key] += 1
        except Exception as error:
            print(f"[oauth] purge failed node={node} uid={uid} {error}", flush=True)
    return removed

# Everything above is shared with the three routers, including the names that start with an
# underscore, so the star import brings all of them across.

def uid_for_address(address: str) -> str:
    """Which account owns this address.

    The address index lived in Realtime Database, which is not in use any more, so the
    login record itself is asked: a mailbox is keyed by the address it signs in with.
    """
    address = (address or "").strip().lower()
    if "@" not in address:
        return ""
    try:
        record = auth.get_user_by_email(address)
        if record and record.uid:
            return str(record.uid).strip().lower()
    except Exception as error:
        # No Firebase login any more: a mailbox is now keyed by its own address, which is
        # the uid the Indo Account sign in gives us, so the address itself is the owner.
        print(f"[identity] no login record for {address} ({error}); using the address as the uid",
              flush=True)
        return address
    try:
        name = rtdb_safe_key(address.split("@")[0])
        return resolve_uid(rtdb.reference(f"usernames/{name}").get())
    except Exception:
        return ""

def storage_figures(uid: str, kind: str = "personal") -> tuple:
    """(used, limit) for a mailbox, read from Indo Account's app item.

    That item is the truth about the plan and the space, so the check before a send and the
    meter in the page read the same numbers.
    """
    from shared import identity

    app = identity.app_item(uid, kind) or {}
    used = int(app.get("storageUsedBytes") or 0)
    plan = str(app.get("plan") or "free").lower()
    limit = int(app.get("storageLimitBytes") or 0) or plan_storage_bytes(plan)

    # A paid month that has run out goes back to free. The mail is never deleted; the
    # ceiling drops to the free one, so a full mailbox can read but not send or receive.
    ends = str(app.get("planEndsAt") or "").strip()
    if plan != "free" and ends:
        try:
            ended = datetime.fromisoformat(ends.replace("Z", "+00:00"))
            if ended < datetime.now(timezone.utc):
                plan = "free"
                limit = plan_storage_bytes("free")
                try:
                    identity.update_app(uid, {"plan": "free", "storageLimitBytes": limit}, kind)
                except Exception as exc:
                    print(f"[plan] could not drop {uid} back to free: {exc}", flush=True)
        except ValueError:
            pass
    return used, limit


def storage_add(uid: str, delta: int, kind: str = "personal") -> int:
    """Move the counter by delta and return the new value. Never below zero."""
    from shared import identity

    used, _limit = storage_figures(uid, kind)
    fresh = max(0, used + int(delta))
    identity.update_app(uid, {"storageUsedBytes": fresh}, kind)
    return fresh


def storage_fits(uid: str, size: int, kind: str = "personal") -> tuple:
    """(fits, used, limit): whether this mail can be added without passing the ceiling."""
    used, limit = storage_figures(uid, kind)
    return (used + int(size) <= limit), used, limit

def mailbox_profile(uid: str, kind: str = "personal") -> dict:
    """The record a route works from: local facts where they exist, Indo Account on top.

    The Realtime Database that used to hold this is gone, so the identity service answers
    for the address, the name and the plan, and anything only the local record knew keeps
    its default instead of failing the request.
    """
    profile = dict(read_profile(uid) or {})
    from shared import identity

    answer = identity.profile(uid, kind)
    if isinstance(answer, dict) and answer.get("eyemail_id"):
        profile["email"] = str(answer.get("eyemail_id")).strip().lower()
        profile["name"] = answer.get("full_name") or profile.get("name") or ""
        if answer.get("secondary_email"):
            profile["recoveryEmail"] = answer.get("secondary_email")
    app = identity.app_item(uid, kind) or {}
    for field in ("plan", "planRenewalAt", "storageUsedBytes", "storageLimitBytes", "connectorLink"):
        if app.get(field) is not None:
            profile[field] = app[field]
    profile.setdefault("accountType", kind)
    if not profile.get("email"):
        profile["email"] = str(uid).lower()
    return profile

def session_new(address: str, access: str, refresh: str, expires_in: int) -> str:
    """Keep the tokens on our side and hand the page a short name for them.

    The page never holds the access token itself, so a token that runs out can be replaced
    on the server without the person noticing.
    """
    sid = "sess_" + secrets.token_urlsafe(24)
    fs_db.collection("sessions").document(sid).set({
        "address": address,
        "access": access,
        "refresh": refresh or "",
        "expiresAt": int(time.time()) + int(expires_in or 3600),
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return sid


def session_access(sid: str):
    """(address, access token) for a session, refreshed when it is nearly out of time."""
    from shared import identity

    try:
        ref = fs_db.collection("sessions").document(sid)
        doc = ref.get()
    except Exception as error:
        print(f"[session] read failed {sid}: {error}", flush=True)
        return None, None
    if not doc.exists:
        return None, None
    data = doc.to_dict() or {}
    address = str(data.get("address") or "")
    access = str(data.get("access") or "")
    refresh = str(data.get("refresh") or "")
    expires_at = int(data.get("expiresAt") or 0)

    if refresh and time.time() >= expires_at - 120:
        answer = identity.refresh_access(refresh)
        if isinstance(answer, dict) and answer.get("access_token"):
            access = str(answer["access_token"])
            ref.update({
                "access": access,
                "refresh": str(answer.get("refresh_token") or refresh),
                "expiresAt": int(time.time()) + int(answer.get("expires_in") or 3600),
            })
        else:
            print(f"[session] refresh refused for {address}: {answer}", flush=True)
    return address, access

# ---------- the connector's own records ----------
# These used to live in Realtime Database. It is gone, so they live in Firestore beside the
# mailbox they belong to: one document for the address, one for the apps, one for the stops.

def mcp_doc(uid: str, name: str):
    return fs_db.collection("users").document(uid).collection("mcp").document(name)


def mcp_get(uid: str, name: str, default=None):
    try:
        found = mcp_doc(uid, name).get()
    except Exception as error:
        print(f"[mcp] read {name} failed for {uid}: {error}", flush=True)
        return default
    return (found.to_dict() or {}) if found.exists else default


def mcp_set(uid: str, name: str, data: dict):
    mcp_doc(uid, name).set(data)


def mcp_clear(uid: str, name: str):
    mcp_doc(uid, name).delete()


def mcp_token_put(token: str, uid: str):
    fs_db.collection("mcpTokens").document(token_key(token)).set({"uid": uid})


def mcp_token_uid(token: str):
    try:
        found = fs_db.collection("mcpTokens").document(token_key(token)).get()
    except Exception as error:
        print(f"[mcp] token read failed: {error}", flush=True)
        return None
    if not found.exists:
        return None
    return str((found.to_dict() or {}).get("uid") or "") or None


def mcp_token_remove(token: str):
    try:
        fs_db.collection("mcpTokens").document(token_key(token)).delete()
    except Exception:
        pass

# ---------- attachments, kept in Cloudflare R2 ----------
# The mail itself stays in Firestore. A file too big to sit inside a mail document goes to
# R2, and the mail keeps only its key, name and size, so the space it takes is countable.

R2_ACCOUNT_ID = os.environ.get("R2_ACCOUNT_ID", "").strip()
R2_BUCKET = os.environ.get("R2_BUCKET", "").strip()
R2_ACCESS_KEY_ID = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
R2_SECRET_ACCESS_KEY = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()

ATTACHMENT_MAX_BYTES = 25 * 1024 * 1024      # one mail's files together
ATTACHMENT_MAX_PER_MAIL = 10


def r2_on() -> bool:
    return bool(R2_ACCOUNT_ID and R2_BUCKET and R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY)


def r2_client():
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        endpoint_url=f"https://{R2_ACCOUNT_ID}.r2.cloudflarestorage.com",
        aws_access_key_id=R2_ACCESS_KEY_ID,
        aws_secret_access_key=R2_SECRET_ACCESS_KEY,
        region_name="auto",
        config=Config(signature_version="s3v4"),
    )


def r2_put(key: str, data: bytes, content_type: str = "application/octet-stream"):
    r2_client().put_object(Bucket=R2_BUCKET, Key=key, Body=data, ContentType=content_type)


def r2_get(key: str):
    answer = r2_client().get_object(Bucket=R2_BUCKET, Key=key)
    return answer["Body"].read(), answer.get("ContentType") or "application/octet-stream"


def r2_delete(key: str):
    try:
        r2_client().delete_object(Bucket=R2_BUCKET, Key=key)
    except Exception as error:
        print(f"[r2] delete failed {key}: {error}", flush=True)

__all__ = [name for name in dir() if not name.startswith("__")]
