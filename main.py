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
from fastapi import FastAPI, HTTPException, Header, Depends, Request, Response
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

# 1. Initialize Firebase Admin SDK (Realtime Database + Cloud Firestore)
RTDB_URL = os.environ.get(
    "FIREBASE_DATABASE_URL",
    "https://eyemail-c3398-default-rtdb.asia-southeast1.firebasedatabase.app"
).rstrip("/")

if not firebase_admin._apps:
    sa_json = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON")
    if sa_json:
        cred_dict = json.loads(sa_json)
        cred = credentials.Certificate(cred_dict)
    elif os.path.exists("serviceAccountKey.json"):
        cred = credentials.Certificate("serviceAccountKey.json")
    else:
        raise RuntimeError("Missing FIREBASE_SERVICE_ACCOUNT_JSON environment variable.")
    firebase_admin.initialize_app(cred, {"databaseURL": RTDB_URL})

fs_db = firestore.client()

# 2. FastAPI App Setup
app = FastAPI(title="Eyemail Dual-DB Backend API", version="4.0.0")

ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS",
    "https://eyemail.in,https://www.eyemail.in,https://eyemail.indoworkspace.in,https://sankalpteam.github.io,https://indoworkspace.github.io,http://localhost:5500,http://127.0.0.1:5500"
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in ALLOWED_ORIGINS if origin.strip()],
    # The site now lives on a subdomain of indoworkspace.in, and a CORS refusal there looks
    # like a broken page rather than a permission problem. The pattern covers the domain and
    # its subdomains, so a new address does not need an environment change to work.
    allow_origin_regex=r"https://([a-z0-9-]+\.)*(indoworkspace\.in|github\.io)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
INTERNAL_API_SECRET = os.environ.get("INTERNAL_API_SECRET", "")
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")
DOMAIN_NAME = "eyemail.in"
FREE_STORAGE_LIMIT_BYTES = 1 * 1024 * 1024 * 1024  # 1 GB Free Storage

# What each plan gives, in bytes. The three plans on the site are these three numbers.
PLAN_STORAGE_BYTES = {
    "free": 1 * 1024 * 1024 * 1024,      # 1 GB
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


# Where Indo-Account lives, and how long an answer from it is trusted. Empty means this
# road is not switched on yet, and only Firebase tokens are accepted.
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


def verify_caller(authorization: str = Header(None), x_account_kind: str = Header(None)):
    """Who is calling. Firebase today, Indo-Account as well once it is switched on.

    One place, so the day the identity service changes, no route has to be touched.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.split("Bearer ")[1].strip()
    kind = (x_account_kind or "").strip().lower()
    if kind and kind not in ACCOUNT_KINDS:
        raise HTTPException(status_code=400, detail="Say personal or business.")

    try:
        claims = auth.verify_id_token(token)
    except Exception:
        claims = None

    if claims is None:
        address = _indo_whoami(token, kind)
        if not address:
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


# --- Two trees, one door ---------------------------------------------------------------
# Personal mail lives under personal/, a business lives under business/<domain>/. The
# users/ node stays, but only as the door: it says which tree an address lives in, so a
# lookup by address is one read and never a scan of both.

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
                   cc: List[str] | None = None, bcc: List[str] | None = None):
    """The one door every mail goes through.

    Amazon carries it when the keys are on the server, Brevo until then. Callers never
    choose, so the switch is a setting and not a code change.
    """
    if ses.provider() == "ses":
        return ses.send(sender_name, sender_email, to_email, subject, body, cc, bcc)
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


def take_slot(path: str, max_count: int, window_seconds: int) -> None:
    """Count one request in the current window, atomically, or refuse it.

    The counter lives at `path` as {windowStart, count}. The transaction is what
    makes it safe: two requests arriving together cannot both read the same
    count and both write count+1.
    """
    now = int(time.time())
    window_start = now - (now % window_seconds)
    ref = rtdb.reference(path)

    def bump(current):
        current = current or {}
        if int(current.get("windowStart", 0)) != window_start:
            return {"windowStart": window_start, "count": 1}
        count = int(current.get("count", 0))
        if count >= max_count:
            raise RateLimited(window_start + window_seconds - now)
        return {"windowStart": window_start, "count": count + 1}

    try:
        ref.transaction(bump)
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
    ref = rtdb.reference(path)

    def bump(current):
        current = current or {}
        used = int(current.get("externalSent", 0))
        if used >= daily_limit:
            raise RateLimited(60)
        return {"externalSent": used + (0 if dry_run else 1)}

    try:
        ref.transaction(bump)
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


@app.get("/health")
def health_check():
    """UptimeRobot ping endpoint to keep Render awake 24/7"""
    return {"status": "ok", "service": "eyemail-dual-db-backend", "timestamp": datetime.now(timezone.utc).isoformat()}


# ==============================================================================
# 1. REALTIME DATABASE USER REGISTRATION & PROFILE
# ==============================================================================
@app.get("/api/check-username/{raw_username}")
def check_username(raw_username: str):
    username = validate_username_format(raw_username)
    safe_user = rtdb_safe_key(username)
    existing = rtdb.reference(f"usernames/{safe_user}").get()
    return {
        "username": username,
        "email": f"{username}@{DOMAIN_NAME}",
        "available": existing is None
    }


@app.post("/api/auth/register-mailbox")
def register_mailbox(payload: RegisterMailboxRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    username = validate_username_format(payload.username)
    safe_user = rtdb_safe_key(username)
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    clean_name = payload.name.strip() or username
    recovery_email = payload.recovery_email.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat()

    node = user_node(uid)
    user_ref = rtdb.reference(f"users/{node}")
    existing_user = user_ref.get()
    if existing_user:
        return {"status": "exists", "profile": existing_user}
    if read_profile(uid):
        return {"status": "exists", "profile": read_profile(uid)}

    # The recovery address must be proven before the mailbox is created.
    verified = rtdb.reference(pending_path(uid, "verified")).get()
    if not verified:
        raise HTTPException(status_code=403, detail="Verify your recovery email first.")
    if int(time.time()) > int(verified.get("expiresAt", 0)):
        rtdb.reference(f"pending/{user_node(uid)}").delete()
        raise HTTPException(status_code=403, detail="Verification expired. Please verify again.")
    if (verified.get("recoveryEmail") or "").lower() != recovery_email:
        raise HTTPException(status_code=400, detail="Recovery email does not match the one you verified.")

    # Two people can pick the same name in the same second, and a read-then-write let both
    # through: the second overwrote the first, and the first person's mail then arrived in
    # the second person's mailbox. The claim is a transaction so only one can win.
    username_ref = rtdb.reference(f"usernames/{safe_user}")

    class _Taken(Exception):
        pass

    def claim(current):
        if current is None:
            return uid
        if resolve_uid(current) == uid:
            return uid
        raise _Taken()

    try:
        username_ref.transaction(claim)
    except _Taken:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} is already taken.")
    except Exception as exc:
        print(f"[signup] claim failed for {eyemail_address}: {exc}", flush=True)
        raise HTTPException(status_code=503, detail="Could not reserve that address just now. Try again.")

    # The one place receiving looks: address to account.
    _address_index_set(eyemail_address, uid, kind="mailbox", domain=DOMAIN_NAME)
    own_ref(uid, f"addresses/{_safe_address(eyemail_address)}").set({
        "address": eyemail_address,
        "kind": "mailbox",
        "domain": DOMAIN_NAME,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })

    # Save user profile & quota in Realtime Database
    # Only what the mail product needs. The address is the uid, so it is stored
    # once as email; the local part is derived, never copied. Nothing about a
    # person's identity beyond this belongs here.
    kind = (payload.account_type or "personal").strip().lower()
    if kind not in ("personal", "business"):
        kind = "personal"

    profile_data = {
        "name": clean_name,
        "email": eyemail_address,
        "recoveryEmail": recovery_email,
        "recoveryVerified": True,
        # Only a business mailbox records a kind and a plan. A personal one is personal by
        # being absent, and free is the default, so neither is written for it.
        "storageUsedBytes": 512,
        "storageLimitBytes": plan_storage_bytes("basic" if kind == "business" else "free"),
        "createdAt": now_iso,
    }
    if kind == "business":
        # A business mailbox is never free: it waits for the plan it chose.
        profile_data["accountType"] = "business"
        profile_data["plan"] = "pending"

    # The agreement, kept as a fact with a date: which words were accepted, and when.
    # Without this there is no way to answer "I never agreed to that" later.
    if payload.terms_version or payload.terms_accepted_at:
        profile_data["terms"] = {
            "version": (payload.terms_version or "unstated").strip()[:32],
            "acceptedAt": (payload.terms_accepted_at or now_iso).strip()[:40],
            "page": f"/settings/terms-of-use/",
        }
    try:
        write_profile(uid, profile_data)
    except Exception as exc:
        print(f"[signup] profile write failed for {eyemail_address}: {exc}", flush=True)
        try:
            if resolve_uid(username_ref.get()) == uid:
                username_ref.delete()
        except Exception:
            pass
        raise HTTPException(status_code=503, detail="Could not create the mailbox just now. Try again.")

    # Save Welcome Email in Cloud Firestore
    fs_db.collection("users").document(uid).collection("emails").add({
        "from": f"welcome@{DOMAIN_NAME}",
        "fromName": "Eyemail Team",
        "to": eyemail_address,
        "subject": f"Welcome to Eyemail, {clean_name}!",
        "body": (
            f"Hi {clean_name},\n\n"
            f"Your {eyemail_address} mailbox is active with 2FA OTP protection and 1 GB free storage.\n\n"
            f"You can send and receive emails with Gmail, Yahoo, and other Eyemail users instantly.\n\n"
            f"— Team Eyemail"
        ),
        "snippet": f"Hi {clean_name}, your {eyemail_address} mailbox is now active.",
        "folder": "inbox",
        "read": False,
        "starred": True,
        "timestamp": firestore.SERVER_TIMESTAMP,
        "createdAt": now_iso,
    })

    # The account exists now, so nothing about the signup is needed any more.
    rtdb.reference(f"pending/{user_node(uid)}").delete()

    return {"status": "created", "profile": profile_data}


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
                doc.reference.delete()
                removed += 1
                if removed >= max_docs:
                    break
    except Exception as error:
        print(f"[trash] purge skipped for {uid}: {error}", flush=True)

    if freed:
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


@app.get("/api/user/profile")
def get_user_profile(user=Depends(verify_firebase_user)):
    uid = user["uid"]
    purge_old_trash(uid)
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found in Realtime Database")

    # A mailbox made before the limit was stored has no limit field, and the site then
    # showed "0 GB" and a meter that looked broken. Answer with the numbers always.
    used, limit, _full = storage_state(profile)
    used += _draft_bytes(uid)
    profile = dict(profile)
    profile["storageUsedBytes"] = used
    profile["storageLimitBytes"] = limit
    return {"profile": profile}


# ==============================================================================
# 1a. SIGNUP: THE ACCOUNT IS CREATED HERE, WITH THE ADDRESS AS THE UID
# ==============================================================================
@app.post("/api/auth/signup")
def public_signup(payload: PublicSignupRequest):
    """Create the Firebase account with uid = username@eyemail.in, then mail a code.

    The uid has to be chosen by the server: a client signup gets a random uid, and
    we want one identifier for the login, the profile and the mailbox.
    """
    username = validate_username_format(payload.username)
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    clean_name = (payload.name or "").strip() or username
    recovery_email = (payload.recovery_email or "").strip().lower()
    password = payload.password or ""

    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
    if len(password) > 128:
        raise HTTPException(status_code=400, detail="Password is too long.")

    safe_user = rtdb_safe_key(username)

    def _taken(name: str) -> bool:
        if rtdb.reference(f"usernames/{rtdb_safe_key(name)}").get() is not None:
            return True
        try:
            auth.get_user(f"{name}@{DOMAIN_NAME}")
            return True
        except auth.UserNotFoundError:
            return False
        except Exception:
            return False

    if _taken(username) and payload.auto_address:
        # The same first name is common. Take the next free one rather than stopping.
        for n in range(2, 40):
            candidate = f"{username[:26]}{n}"
            if not _taken(candidate):
                username = candidate
                eyemail_address = f"{username}@{DOMAIN_NAME}"
                safe_user = rtdb_safe_key(username)
                break
        else:
            raise HTTPException(status_code=409, detail="Too many mailboxes share that name. Try another name.")

    if rtdb.reference(f"usernames/{safe_user}").get() is not None:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} is already taken.")

    try:
        auth.get_user(eyemail_address)
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except auth.UserNotFoundError:
        pass
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Could not check the address.")

    try:
        auth.create_user(
            uid=eyemail_address,
            email=eyemail_address,
            password=password,
            display_name=clean_name,
            email_verified=True,
        )
    except auth.EmailAlreadyExistsError:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except auth.UidAlreadyExistsError:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except Exception:
        raise HTTPException(status_code=500, detail="Could not create the account.")

    now = int(time.time())
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    sweep_pending()

    otp_ref = rtdb.reference(pending_path(eyemail_address, "otp"))
    otp_ref.set({
        "otp": otp_code,
        "recoveryEmail": recovery_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS,
        "attempts": 0,
        "sentAt": now,
    })

    body = (
        f"Welcome to Eyemail.\n\n"
        f"Your verification code is:\n\n"
        f"{otp_code}\n\n"
        f"Enter it on the signup page to activate {eyemail_address}. It expires in 10 minutes.\n\n"
        f"— Team Eyemail"
    )
    send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", recovery_email,
                   f"{otp_code} is your Eyemail verification code", body)

    return {
        "status": "otp_sent",
        "email": eyemail_address,
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS,
    }


# ==============================================================================
# 1b. SIGNUP: VERIFY THE RECOVERY EMAIL BEFORE THE MAILBOX IS CREATED
# ==============================================================================
@app.post("/api/auth/send-signup-otp")
def send_signup_otp(payload: SignupOtpRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]

    if read_profile(uid):
        raise HTTPException(status_code=409, detail="This account is already registered. Please sign in.")

    recovery_email = payload.recovery_email.strip().lower()
    sweep_pending()
    otp_ref = rtdb.reference(pending_path(uid, "otp"))
    previous = otp_ref.get() or {}
    now = int(time.time())

    last_sent = int(previous.get("sentAt", 0))
    if last_sent and now - last_sent < 60:
        raise HTTPException(status_code=429, detail=f"Please wait {60 - (now - last_sent)}s before asking for another code.")
    take_slot(usage_path(uid, "limits/otp"), max_count=10, window_seconds=3600)

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    otp_ref.set({
        "otp": otp_code,
        "recoveryEmail": recovery_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS,
        "attempts": 0,
        "sentAt": now,
    })

    body = (
        f"Welcome to Eyemail.\n\n"
        f"Your verification code is:\n\n"
        f"{otp_code}\n\n"
        f"Enter it on the signup page to activate your mailbox. It expires in 10 minutes.\n\n"
        f"— Team Eyemail"
    )
    send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", recovery_email,
                   f"{otp_code} is your Eyemail verification code", body)

    return {
        "status": "otp_sent",
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS,
    }


@app.post("/api/auth/verify-signup-otp")
def verify_signup_otp(payload: VerifySignupOtpRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    entered = payload.otp.strip()
    otp_ref = rtdb.reference(pending_path(uid, "otp"))
    record = otp_ref.get()

    if not record:
        raise HTTPException(status_code=400, detail="No active code found. Please request a new one.")
    if int(time.time()) > int(record.get("expiresAt", 0)):
        otp_ref.delete()
        raise HTTPException(status_code=400, detail="Code expired. Please request a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        otp_ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new code.")

    if not secrets.compare_digest(entered, str(record.get("otp", ""))):
        otp_ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="That code is not correct.")

    now = int(time.time())
    rtdb.reference(pending_path(uid, "verified")).set({
        "recoveryEmail": record.get("recoveryEmail", ""),
        "verifiedAt": now,
        "expiresAt": now + SIGNUP_VERIFIED_TTL_SECONDS,
    })
    otp_ref.delete()

    return {"status": "verified", "expiresInSeconds": SIGNUP_VERIFIED_TTL_SECONDS}


# ==============================================================================
# 2. OPTIONAL LOGIN 2FA OTP (kept for later use, not required to sign in)
# ==============================================================================
@app.post("/api/auth/send-login-otp")
def send_login_otp(user=Depends(verify_firebase_user)):
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="User profile not found.")

    recovery_email = (profile.get("recoveryEmail") or "").strip().lower()
    eyemail_addr = profile.get("email", "")
    user_name = profile.get("name", "User")

    if not recovery_email or "@" not in recovery_email:
        raise HTTPException(status_code=400, detail="No recovery email linked to this account.")

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = int(time.time()) + OTP_EXPIRY_SECONDS

    # Save OTP in Realtime Database
    rtdb.reference(under_user(uid, "otp/login")).set({
        "otp": otp_code,
        "expiresAt": expires_at,
        "attempts": 0
    })

    body = (
        f"Hi {user_name},\n\n"
        f"Your Eyemail login verification code for {eyemail_addr} is:\n\n"
        f"{otp_code}\n\n"
        f"This code expires in 5 minutes. Never share this OTP with anyone.\n\n"
        f"— Eyemail Security Team"
    )
    send_via_brevo("Eyemail Security", f"security@{DOMAIN_NAME}", recovery_email, f"{otp_code} is your Eyemail Login OTP", body)

    return {
        "status": "otp_sent",
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": OTP_EXPIRY_SECONDS
    }


@app.post("/api/auth/verify-login-otp")
def verify_login_otp(payload: VerifyLoginOtpRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    entered_otp = payload.otp.strip()
    otp_ref = rtdb.reference(under_user(uid, "otp/login"))
    record = otp_ref.get()

    if not record:
        raise HTTPException(status_code=400, detail="No active OTP found. Please request a new OTP.")

    if int(time.time()) > int(record.get("expiresAt", 0)):
        otp_ref.delete()
        raise HTTPException(status_code=400, detail="OTP has expired. Please request a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        otp_ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new OTP.")

    if not secrets.compare_digest(entered_otp, str(record.get("otp", ""))):
        otp_ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="Invalid OTP code. Please try again.")

    otp_ref.delete()
    rtdb.reference(own_path(uid, "profile/lastLoginAt")).set(datetime.now(timezone.utc).isoformat())
    _log_activity(uid, "signIn", "")
    return {"status": "verified"}


# ==============================================================================
# 2b. SETTINGS: CHANGE THE RECOVERY EMAIL, SIGN OUT EVERYWHERE, DELETE THE ACCOUNT
# ==============================================================================
@app.post("/api/auth/send-recovery-otp")
def send_recovery_otp(payload: RecoveryEmailRequest, user=Depends(verify_firebase_user)):
    """Mail a code to the new recovery address before we believe it."""
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Mailbox not found.")

    new_email = payload.recovery_email.strip().lower()
    if new_email == (profile.get("recoveryEmail") or "").strip().lower():
        raise HTTPException(status_code=400, detail="That is already your recovery email.")

    take_slot(usage_path(uid, "limits/recovery"), max_count=3, window_seconds=3600)

    now = int(time.time())
    code = f"{secrets.randbelow(900000) + 100000}"
    rtdb.reference(under_user(uid, "otp/recovery")).set({
        "otp": code, "recoveryEmail": new_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS, "attempts": 0,
    })

    body = (
        f"Confirm this address for your Eyemail account.\n\n"
        f"Your code is:\n\n{code}\n\n"
        f"It expires in 10 minutes. If you did not ask for this, ignore this mail.\n\n"
        f"— Team Eyemail"
    )
    send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", new_email,
                   f"{code} is your Eyemail confirmation code", body)

    return {"status": "otp_sent", "maskedRecoveryEmail": mask_email(new_email),
            "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS}


@app.post("/api/auth/verify-recovery-otp")
def verify_recovery_otp(payload: OtpOnlyRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    ref = rtdb.reference(under_user(uid, "otp/recovery"))
    record = ref.get() or {}
    if not record:
        raise HTTPException(status_code=400, detail="Ask for a code first.")
    if int(time.time()) > int(record.get("expiresAt", 0)):
        ref.delete()
        raise HTTPException(status_code=400, detail="That code has expired. Ask for a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong codes. Ask for a new one.")

    if not secrets.compare_digest(str(payload.otp).strip(), str(record.get("otp", ""))):
        ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="That code is not correct.")

    new_email = record.get("recoveryEmail")
    rtdb.reference(f"users/{user_node(uid)}").update({
        "recoveryEmail": new_email,
        "recoveryVerified": True,
    })
    ref.delete()
    return {"status": "updated", "recoveryEmail": new_email}


@app.post("/api/auth/sign-out-all")
def sign_out_all(user=Depends(verify_firebase_user)):
    """Revoke every refresh token; each device must sign in again."""
    uid = user["uid"]
    try:
        auth.revoke_refresh_tokens(uid)
    except Exception:
        raise HTTPException(status_code=500, detail="Could not end the other sessions.")

    # The phones must stop buzzing too, or "signed out everywhere" is only half true.
    for path in (push_path(uid, "fcm"), push_path(uid, "web")):
        try:
            rtdb.reference(path).delete()
        except Exception:
            pass

    return {"status": "signed_out_all"}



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


@app.post("/api/auth/delete-account")
def delete_account(user=Depends(verify_firebase_user)):
    """Remove the mailbox, its mail, its address and the login. Not reversible."""
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Mailbox not found.")

    username = (profile.get("username") or profile.get("email", "").split("@")[0] or "").lower()

    deleted = 0
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        for doc in coll.stream():
            doc.reference.delete()
            deleted += 1
    except Exception as error:
        print(f"[account] mail delete failed uid={uid} {error}", flush=True)
        raise HTTPException(status_code=500, detail="Mail could not be deleted. Nothing was removed.")

    try:
        auth.delete_user(uid)
    except auth.UserNotFoundError:
        pass
    except Exception:
        raise HTTPException(status_code=500, detail="The login could not be removed.")

    released = _release_account_extras(uid)
    addresses_released = _address_index_release(uid)
    _mcp_oauth_purge(uid)

    if username:
        rtdb.reference(f"usernames/{rtdb_safe_key(username)}").delete()
    rtdb.reference(f"users/{user_node(uid)}").delete()
    # The account exists now, so nothing about the signup is needed any more.
    rtdb.reference(f"pending/{user_node(uid)}").delete()
    for path in (push_path(uid, "fcm"), push_path(uid, "web"), push_path(uid, "last")):
        try:
            rtdb.reference(path).delete()
        except Exception:
            pass

    return {
        "status": "deleted",
        "messages": deleted,
        "tokensReleased": released["tokens"],
        "domainsReleased": released["domains"],
        "addressesReleased": addresses_released,
    }


# ==============================================================================
# 3. FORGOT PASSWORD VIA RECOVERY EMAIL
# ==============================================================================
@app.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest):
    raw = payload.eyemail.strip().lower()
    username = raw.split("@")[0] if "@" in raw else raw
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    safe_user = rtdb_safe_key(username)

    # Answering "no such account" would let a stranger test addresses one by one.
    # The answer is the same whether the address exists or not.
    uid = resolve_uid(rtdb.reference(f"usernames/{safe_user}").get())
    if not uid:
        return {
            "status": "sent",
            "maskedRecoveryEmail": "",
            "detail": f"If {eyemail_address} exists, a reset link has been sent to its recovery email.",
        }

    take_slot(usage_path(uid, "limits/forgot"), max_count=3, window_seconds=3600)

    profile = read_profile(uid)
    recovery_email = (profile.get("recoveryEmail") or "").strip().lower()

    if not recovery_email or "@" not in recovery_email:
        raise HTTPException(status_code=400, detail="No recovery email linked to this account.")

    # The link points at our own page, so the password a person chooses can be checked
    # against the company's rules before Firebase is told about it.
    token = secrets.token_urlsafe(32)
    own_ref(uid, "resetToken").set({
        "hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "at": datetime.now(timezone.utc).isoformat(),
        "tries": 0,
        "company": str(profile.get("orgDomain") or ""),
    })
    reset_link = f"{CONNECTOR_BASE_URL}/auth/personal/reset.html?t={token}"

    body = (
        f"Hi {profile.get('name', username)},\n\n"
        f"Click the secure link below to reset your password for {eyemail_address}:\n"
        f"{reset_link}\n\n"
        f"If you did not request this, please ignore this email.\n\n"
        f"— Eyemail Security Team"
    )
    send_via_brevo("Eyemail Security", f"security@{DOMAIN_NAME}", recovery_email, f"Reset password for {eyemail_address}", body)

    return {"status": "sent", "maskedRecoveryEmail": mask_email(recovery_email)}


class ResetRequest(BaseModel):
    token: str = ""
    password: str = ""


@app.post("/api/auth/reset-password")
def reset_password_with_token(payload: ResetRequest):
    """Set a new password from our own page, checked against the company's rules.

    This is the one road a password takes, so the rules a company sets are the rules that
    actually apply, instead of advice a page happens to follow.
    """
    token = (payload.token or "").strip()
    password = payload.password or ""
    if not token:
        raise HTTPException(status_code=400, detail="That link is not complete.")

    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    found_uid = None
    found_ref = None
    # Find the record that holds this token. Tokens are random, so this walks the accounts
    # of the two trees only, and stops at the first match.
    candidates = []
    try:
        personal_tree = rtdb.reference("personal").get() or {}
        if isinstance(personal_tree, dict):
            candidates.extend(personal_tree.keys())
    except Exception:
        pass
    try:
        unclaimed = rtdb.reference("business/unclaimed/accounts").get() or {}
        if isinstance(unclaimed, dict):
            candidates.extend([f"business/unclaimed/accounts/{k}" for k in unclaimed.keys()])
    except Exception:
        pass

    for name in candidates:
        base = f"personal/{name}" if not str(name).startswith("business/") else str(name)
        stored = rtdb.reference(f"{base}/resetToken").get()
        if isinstance(stored, dict) and stored.get("hash") == digest:
            tail = str(name).split("/")[-1]
            found_uid = tail.replace(",", ".")
            found_ref = f"{base}/resetToken"
            stored_at = stored
            break

    if not found_ref:
        raise HTTPException(status_code=400, detail="That link has expired or was already used.")

    try:
        when = datetime.fromisoformat(str(stored_at.get("at")).replace("Z", "+00:00"))
    except Exception:
        when = datetime.now(timezone.utc)
    if (datetime.now(timezone.utc) - when).total_seconds() > 3600:
        rtdb.reference(found_ref).delete()
        raise HTTPException(status_code=400, detail="That link has expired. Ask for another.")

    profile = read_profile(found_uid) or {}
    company = str(stored_at.get("company") or profile.get("orgDomain") or "")
    if not company:
        # The record may not carry the domain yet. Find the company that lists this person.
        try:
            orgs = rtdb.reference("orgs").get() or {}
            if isinstance(orgs, dict):
                for name, org in orgs.items():
                    members = (org or {}).get("members") if isinstance(org, dict) else None
                    if isinstance(members, dict) and rtdb_safe_key(found_uid) in members:
                        company = str(org.get("domain") or name.replace(",", "."))
                        break
        except Exception:
            pass
    rules = (_org_ref(company, "security").get() if company else {}) or {}
    if isinstance(rules, dict) and rules:
        minimum = int(rules.get("minLength", 8) or 8)
        if len(password) < minimum:
            raise HTTPException(status_code=400, detail=f"The company asks for at least {minimum} characters.")
        if rules.get("needNumber") and not re.search(r"\d", password):
            raise HTTPException(status_code=400, detail="The company asks for a number in the password.")
        if rules.get("needSymbol") and not re.search(r"[^A-Za-z0-9]", password):
            raise HTTPException(status_code=400, detail="The company asks for a symbol in the password.")

    if len(password) < 6:
        raise HTTPException(status_code=400, detail="A password needs at least six characters.")

    try:
        auth.update_user(found_uid, password=password)
    except Exception as error:
        print(f"[reset] could not set the password for {found_uid}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The password could not be set just now.")

    rtdb.reference(found_ref).delete()
    return {"status": "ok", "address": found_uid}


# ==============================================================================
# 4. BUSINESS CUSTOM DOMAIN & DNS RECORDS STORAGE (Realtime Database)
# ==============================================================================
# ------------------------------------------------------------------------------
# The company pool
#
# A business is one bill and one space. The mail stays with each person, and the space is
# counted once, on the org. An employee never sees a meter, because a shared pool he cannot
# see the edges of is not his to worry about.
# ------------------------------------------------------------------------------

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


@app.post("/api/domains/add")
def add_business_domain(payload: AddBusinessDomainRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    profile = read_profile(uid)
    if str(profile.get("accountType") or "personal").lower() != "business":
        raise HTTPException(
            status_code=403,
            detail="A personal mailbox has no domain. Make a business mailbox for that.",
        )
    domain = payload.domain.strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain) or domain == DOMAIN_NAME:
        raise HTTPException(status_code=400, detail="Enter a valid custom domain (e.g. yourcompany.in)")

    safe_dom = rtdb_safe_key(domain)
    dom_ref = rtdb.reference(f"domains/{safe_dom}")
    existing_pointer = dom_ref.get()
    if existing_pointer is not None:
        owner = str((existing_pointer or {}).get("ownerUid") or "") if isinstance(existing_pointer, dict) else ""
        if owner and owner != uid:
            raise HTTPException(status_code=409, detail="This domain is registered to another account.")
        # The same person asking again: finish the job rather than refuse. This is what a
        # claim made before the records moved looks like from here.

    verify_token = f"eyemail-verify={secrets.token_hex(8)}"
    now_iso = datetime.now(timezone.utc).isoformat()

    if ses.provider() == "ses":
        # Amazon makes the domain an identity, and answers with the records the owner adds.
        try:
            dns_records = ses.create_identity(domain)
        except Exception as error:
            print(f"[domains] amazon identity failed domain={domain} {error}", flush=True)
            raise HTTPException(
                status_code=502,
                detail="Amazon could not take this domain just now. Try again in a minute.",
            )
        dns_records.append({"type": "TXT", "host": "@", "value": verify_token, "status": "pending"})
    else:
        dns_records = [
            {"type": "TXT", "host": "@", "value": verify_token, "status": "pending"},
            {"type": "MX", "host": "@", "value": "route1.mx.cloudflare.net", "priority": 10, "status": "pending"},
            {"type": "TXT", "host": "@", "value": "v=spf1 include:spf.brevo.com ~all", "status": "pending"},
        ]

    domain_record = {
        "domain": domain,
        "ownerUid": uid,
        "verified": False,
        "createdAt": now_iso,
        "provider": ses.provider(),
        "dnsRecords": dns_records,
    }
    # The record itself lives inside the person's own node, one place.
    own_ref(uid, f"domains/{safe_dom}").set(domain_record)
    # The top level keeps one line: which person owns this domain. A pointer, not a copy.
    dom_ref.set({"ownerUid": uid})
    # The company, and its one space, is made the moment it has a domain.
    _org_ensure(domain, uid)
    rtdb.reference(f"users/{user_node(uid)}/orgDomain").set(domain)
    current = read_profile(uid)
    if current:
        current["orgDomain"] = domain
        current["panelDomain"] = domain
        write_profile(uid, current)

    return {"status": "added", "domainInfo": domain_record}


class OrgMemberRequest(BaseModel):
    address: str = ""


@app.post("/api/orgs/members")
def org_add_member(payload: OrgMemberRequest, user=Depends(verify_firebase_user)):
    """The owner adds a person. The person sets their own password, and the owner never sees it."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has members.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add a person.")

    # A business mailbox is never free, and this is checked every single time an address is
    # made, not only at sign up, so a lapsed plan stops new mailboxes the same day.
    plan = str(org.get("plan") or "").strip().lower()
    if plan not in ("basic", "business"):
        raise HTTPException(
            status_code=402,
            detail="Buy a plan first. No mailbox can be made on this domain until the plan is paid.",
        )
    domain = str(org.get("domain") or "").lower()
    address = (payload.address or "").strip().lower()
    if "@" not in address:
        address = f"{address}@{domain}"
    if not address.endswith("@" + domain):
        raise HTTPException(status_code=400, detail=f"An address on {domain}, please.")
    local = address.split("@")[0]
    if not re.match(r"^[a-z0-9][a-z0-9._-]{1,29}$", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots, dashes.")
    if _address_index_get(address):
        raise HTTPException(status_code=409, detail="That address is already taken.")

    storage = org.get("storage") or {}
    seats = len([m for m in (org.get("members") or {}).values() if isinstance(m, dict)])
    if seats >= int(org.get("seatsAllowed") or 50):
        raise HTTPException(status_code=403, detail="No room for another person on this plan.")

    # A password nobody knows: the person sets their own from the code we mail.
    throwaway = secrets.token_urlsafe(24)
    try:
        auth.create_user(
            uid=address,
            email=address,
            password=throwaway,
            display_name=local,
            email_verified=True,
        )
    except auth.EmailAlreadyExistsError:
        raise HTTPException(status_code=409, detail="That address already has a login.")
    except Exception:
        raise HTTPException(status_code=500, detail="Could not make that login.")

    now_iso = datetime.now(timezone.utc).isoformat()
    write_profile(address, {
        "name": local,
        "email": address,
        "accountType": "business",
        "plan": str(org.get("plan") or "pending"),
        "orgDomain": domain,
        "recoveryEmail": "",
        "recoveryVerified": False,
        "storageUsedBytes": 0,
        "storageLimitBytes": int(storage.get("limitBytes") or 0),
        "createdAt": now_iso,
    })
    _address_index_set(address, address, "mailbox", domain)
    _org_ref(domain, f"members/{rtdb_safe_key(address)}").set({
        "address": address,
        "role": "employee",
        "status": "invited",
        "usedBytes": 0,
        "addedAt": now_iso,
        "addedBy": uid,
    })

    # The way in: the ordinary reset link, so the person chooses a password we never see.
    try:
        code = f"{secrets.randbelow(900000) + 100000}"
        rtdb.reference(f"pending/{user_node(address)}").set({
            "code": code,
            "createdAt": now_iso,
            "kind": "set-password",
        })
        body = (
            f"Hello,\n\n{uid} has made you a mailbox: {address}\n\n"
            f"Your code is {code}. Open eyemail.in, press Sign in, then Forgot password, "
            f"and use this code to choose your own password.\n\n"
            f"Nobody else knows your password, not even the person who added you.\n"
        )
        send_via_brevo("Eyemail", f"no-reply@{DOMAIN_NAME}", address, "Your Eyemail mailbox", body)
    except Exception as error:
        print(f"[org] invite mail failed for {address}: {error}", flush=True)

    return {"status": "added", "address": address}


@app.get("/api/orgs/members")
def org_list_members(user=Depends(verify_firebase_user)):
    """The people on this company, as the owner sees them. No password is anywhere here."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has members.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see the people.")
    rows = []
    for key, member in (org.get("members") or {}).items():
        if not isinstance(member, dict):
            continue
        rows.append({
            "address": str(member.get("address") or key.replace(",", ".")),
            "role": str(member.get("role") or "employee"),
            "status": str(member.get("status") or "invited"),
            "usedBytes": int(member.get("usedBytes") or 0),
            "addedAt": str(member.get("addedAt") or ""),
        })
    rows.sort(key=lambda r: r["address"])
    return {"domain": str(org.get("domain") or ""), "members": rows, "total": len(rows)}


class MemberStateRequest(BaseModel):
    state: str = ""          # "suspended" or "active", the whole mailbox
    incoming: bool | None = None   # mail in, on its own
    outgoing: bool | None = None   # mail out, on its own


@app.post("/api/orgs/members/{address}/state")
def org_set_member_state(address: str, payload: MemberStateRequest, user=Depends(verify_firebase_user)):
    """Stop a mailbox, or let it work again, without deleting anything.

    A suspended mailbox keeps its mail and its address; it just cannot send, and its owner
    sees it as suspended. Nothing here reads a single mail.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change a mailbox.")
    address = (address or "").strip().lower()
    if address == uid:
        raise HTTPException(status_code=400, detail="The owner cannot suspend themselves.")
    domain = str(org.get("domain") or "")
    key = rtdb_safe_key(address)
    member = _org_ref(domain, f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    changed = {}

    # Two directions, each on its own. A whole-mailbox switch turns both off at once.
    wanted = (payload.state or "").strip().lower()
    if wanted in ("suspended", "active"):
        on = wanted == "active"
        changed["incoming"] = on
        changed["outgoing"] = on
        changed["status"] = wanted
    if payload.incoming is not None:
        changed["incoming"] = bool(payload.incoming)
    if payload.outgoing is not None:
        changed["outgoing"] = bool(payload.outgoing)
    if not changed:
        raise HTTPException(status_code=400, detail="Say suspended, active, incoming or outgoing.")

    # A mailbox with either direction off is not simply active, so the word follows the facts.
    if "status" not in changed:
        still_on = changed.get("incoming", record.get("incoming", True)) or changed.get("outgoing", record.get("outgoing", True))
        changed["status"] = "active" if still_on else "suspended"

    for field, value in changed.items():
        _org_ref(domain, f"members/{key}/{field}").set(value)
        record[field] = value
    write_profile(address, record)
    return {"address": address, **changed}


@app.post("/api/orgs/members/{address}/reset")
def org_send_password_reset(address: str, user=Depends(verify_firebase_user)):
    """Send the person a link to set their own password.

    The owner asks; the link goes to the person, never to the owner, so a password still
    cannot be known by anyone but its owner.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can send a reset.")
    address = (address or "").strip().lower()
    if "@" not in address:
        raise HTTPException(status_code=400, detail="That is not an address.")
    key = rtdb_safe_key(address)
    member = _org_ref(str(org.get("domain")), f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    try:
        link = auth.generate_password_reset_link(address)
    except Exception:
        raise HTTPException(status_code=404, detail="That address has no login to reset.")

    sent = False
    try:
        send_via_brevo(
            "Eyemail",
            f"no-reply@{DOMAIN_NAME}",
            address,
            "Set your Eyemail password",
            "Someone who runs your company's mail asked us to send you this.\n\n"
            "Open this to choose a new password:\n\n"
            f"{link}\n\n"
            "If you did not expect this, you can ignore it. Nothing changes until you set one.",
        )
        sent = True
    except Exception as error:
        print(f"[reset] could not mail {address}: {error}", flush=True)

    if not sent:
        raise HTTPException(status_code=503, detail="The mail could not be sent just now. Try again.")
    return {"status": "sent", "address": address}


@app.delete("/api/orgs/members/{address}")
def org_remove_member(address: str, user=Depends(verify_firebase_user)):
    """Take a person out: the login stops, the address is freed, the mail goes with them."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove a person.")
    address = (address or "").strip().lower()
    if address == uid:
        raise HTTPException(status_code=400, detail="The owner cannot remove themselves.")

    key = rtdb_safe_key(address)
    member = _org_ref(str(org.get("domain")), f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    profile = rtdb.reference(f"users/{user_node(address)}").get() or {}
    try:
        for doc in fs_db.collection("users").document(address).collection("emails").stream():
            doc.reference.delete()
    except Exception as error:
        print(f"[org] could not clear mail for {address}: {error}", flush=True)
    try:
        auth.delete_user(address)
    except auth.UserNotFoundError:
        pass
    except Exception:
        pass
    _address_index_release(address)
    _mcp_oauth_purge(address)
    rtdb.reference(f"users/{user_node(address)}").delete()
    _org_ref(str(org.get("domain")), f"members/{key}").delete()
    return {"status": "removed", "address": address, "had": bool(profile)}


# ------------------------------------------------------------------------------
# Admin
#
# Operations only. Every route here is behind one flag, and not one of them can read a
# mailbox, a subject or a body. If that ever changes, the promise to every customer breaks.
# ------------------------------------------------------------------------------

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


@app.post("/api/admin/signup")
def admin_signup(payload: AdminSignupRequest):
    """Make a panel account for a domain. No mailbox is created, and no address is handed out.

    The login is admin@<domain>, which nobody types and nobody sees: the panel sign in asks
    for the domain and the password, and this is what it maps to.
    """
    domain = (payload.domain or "").strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain) or domain == DOMAIN_NAME:
        raise HTTPException(status_code=400, detail="Enter a valid domain (for example yourcompany.in)")
    if len(payload.password or "") < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")

    uid = f"admin@{domain}"
    if read_profile(uid):
        raise HTTPException(status_code=409, detail="This domain already has a panel account. Sign in instead.")
    try:
        auth.get_user(uid)
        raise HTTPException(status_code=409, detail="This domain already has a panel account. Sign in instead.")
    except auth.UserNotFoundError:
        pass
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Could not check that domain.")

    try:
        auth.create_user(
            uid=uid,
            email=uid,
            password=payload.password,
            display_name=(payload.name or domain)[:60],
            email_verified=True,
        )
    except Exception:
        raise HTTPException(status_code=500, detail="Could not create the panel account.")

    now_iso = datetime.now(timezone.utc).isoformat()
    rtdb.reference(f"users/{user_node(uid)}").set({
        "name": (payload.name or domain).strip()[:60],
        "email": uid,
        "recoveryEmail": str(payload.recovery_email or "").lower(),
        "recoveryVerified": False,
        "accountType": "business",
        "admin": True,
        "panelDomain": domain,
        "orgDomain": domain,
        "plan": "pending",
        "storageUsedBytes": 0,
        "storageLimitBytes": plan_storage_bytes("basic"),
        "createdAt": now_iso,
    })
    # The domain is claimed, unverified, so the panel has something to show and the sweep
    # gives it back if nobody proves it.
    saved = rtdb.reference(f"domains/{rtdb_safe_key(domain)}").get()
    if saved is None:
        rtdb.reference(f"domains/{rtdb_safe_key(domain)}").set({"ownerUid": uid})
    _org_ensure(domain, uid)
    return {"status": "created", "domain": domain}


@app.post("/api/admin/enable")
def admin_enable(user=Depends(verify_firebase_user)):
    """Turn the panel on for the account that is already signed in.

    No second login is made and no mailbox is touched: the person signs in with their own
    address, and this adds one line to their profile. The domain comes later, inside the panel.
    """
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Sign in with an Eyemail account first.")
    profile.update({
        "admin": True,
        "accountType": "business",
        "panelSince": datetime.now(timezone.utc).isoformat(),
    })
    # A panel account is a business record. Until it owns a domain it waits under
    # business/unclaimed, and it is taken out of the personal tree in the same breath.
    rtdb.reference(panel_path(uid)).child("profile").set(profile)
    personal_node = f"personal/{_safe_address(uid)}"
    if rtdb.reference(personal_node).get() is not None:
        rtdb.reference(personal_node).delete()
    door_ref(uid).set({
        "email": str(uid).lower(),
        "tree": "business",
        "domain": "",
    })
    # An address on our own domain is a platform admin; one on a customer domain owns it.
    if domain_of(uid) and domain_of(uid) != DOMAIN_NAME:
        rtdb.reference(f"business/{rtdb_safe_key(domain_of(uid))}/owner").update({
            "uid": uid,
            "email": uid,
            "since": profile["panelSince"],
        })
    return {"status": "enabled", "address": uid, "tree": "business"}


@app.get("/api/admin/whoami")
def admin_whoami(user=Depends(verify_firebase_user)):
    """Whether this account may see the admin door. Says no rather than failing loudly."""
    try:
        scope = _admin_scope(user)
        return {"admin": True, "kind": scope["kind"], "domain": scope["domain"]}
    except HTTPException:
        return {"admin": False, "kind": "", "domain": ""}


@app.get("/api/admin/accounts")
def admin_accounts(user=Depends(verify_firebase_user)):
    scope = _admin_scope(user)
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        rows.append({
            "address": str(profile.get("email") or key.replace(",", ".")),
            "kind": "business" if str(profile.get("accountType") or "").lower() == "business" else "personal",
            "status": str(profile.get("status") or "active"),
            "createdAt": str(profile.get("createdAt") or ""),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["address"])
    return {"accounts": rows[:500], "total": len(rows)}


@app.get("/api/admin/domains")
def admin_domains(user=Depends(verify_firebase_user)):
    scope = _admin_scope(user)
    rows = []
    for key, entry in (rtdb.reference("domains").get() or {}).items():
        if not isinstance(entry, dict):
            continue
        owner_uid = str(entry.get("ownerUid") or "")
        owner_profile = rtdb.reference(f"users/{user_node(owner_uid)}").get() or {}
        saved = rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").get() or {}
        rows.append({
            "domain": str((saved or {}).get("domain") or key.replace(",", ".")),
            "owner": str(owner_profile.get("email") or owner_uid),
            "verified": bool((saved or {}).get("verified")),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["domain"] == scope["domain"]]
    rows.sort(key=lambda r: r["domain"])
    return {"domains": rows[:500]}


@app.get("/api/admin/space")
def admin_space(user=Depends(verify_firebase_user)):
    scope = _admin_scope(user)
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        rows.append({
            "address": str(profile.get("email") or key.replace(",", ".")),
            "usedBytes": int(profile.get("storageUsedBytes") or 0),
            "limitBytes": int(profile.get("storageLimitBytes") or 0),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["usedBytes"], reverse=True)
    return {"accounts": rows[:200]}


@app.get("/api/admin/payments")
def admin_payments(user=Depends(verify_firebase_user)):
    scope = _admin_scope(user)
    rows = []
    for order_id, order in (rtdb.reference("billing_orders").get() or {}).items():
        if not isinstance(order, dict):
            continue
        # An owner is shown his company's orders only. The platform sees all of them.
        if scope["kind"] == "owner":
            domain = str(scope.get("domain") or "")
            address = str(order.get("address") or order.get("uid") or "").lower()
            if not domain or not address.endswith("@" + domain):
                continue
        rows.append({
            "id": order_id,
            "address": str(order.get("address") or order.get("uid") or ""),
            "plan": str(order.get("plan") or ""),
            "status": str(order.get("status") or ""),
            "createdAt": str(order.get("createdAt") or ""),
        })
    rows.sort(key=lambda r: r["createdAt"], reverse=True)
    return {"orders": rows[:200]}


@app.get("/api/admin/abuse")
def admin_abuse(user=Depends(verify_firebase_user)):
    scope = _admin_scope(user)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        address = str(profile.get("email") or key.replace(",", "."))
        sent = rtdb.reference(f"{usage_path(address, 'daily')}/{today}").get() or 0
        plan = str(profile.get("plan") or "free").lower()
        rows.append({
            "address": address,
            "sentToday": int(sent or 0),
            "limit": PAID_DAILY_EXTERNAL_LIMIT if plan != "free" else FREE_DAILY_EXTERNAL_LIMIT,
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["sentToday"], reverse=True)
    return {"accounts": rows[:200]}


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


@app.get("/api/orgs/groups")
def org_list_groups(user=Depends(verify_firebase_user)):
    """The addresses that reach a team, and who is in each one."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "groups").get() or {}
    rows = []
    if isinstance(stored, dict):
        for _key, item in stored.items():
            if not isinstance(item, dict) or not item.get("address"):
                continue
            rows.append({
                "address": item.get("address", ""),
                "members": [m for m in (item.get("members") or []) if isinstance(m, str)],
                "createdAt": item.get("createdAt", ""),
            })
    rows.sort(key=lambda r: r["address"])
    return {"domain": org.get("domain"), "groups": rows, "total": len(rows)}


@app.post("/api/orgs/groups")
def org_add_group(payload: GroupRequest, user=Depends(verify_firebase_user)):
    """Make one address that delivers to everyone in it.

    A group is not a mailbox: it holds no mail of its own. Each person gets their own copy,
    so the pool still counts per person, and nobody can read anyone else's copy.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can make a group.")
    domain = str(org.get("domain") or "")
    local = (payload.address or "").strip().lower().split("@")[0]
    if not local or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,40}", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots and dashes for the group name.")
    address = f"{local}@{domain}"
    if _address_index_get(address):
        raise HTTPException(status_code=409, detail="That address is already a mailbox.")

    wanted = []
    for raw in payload.members or []:
        member = str(raw or "").strip().lower()
        if "@" not in member:
            member = f"{member}@{domain}"
        if member.endswith(f"@{domain}") and _address_index_get(member):
            wanted.append(member)
    if not wanted:
        raise HTTPException(status_code=400, detail="A group needs at least one person who already has a mailbox.")

    _org_ref(domain, f"groups/{_group_key(address)}").set({
        "address": address,
        "members": sorted(set(wanted)),
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "made", "address": address, "members": sorted(set(wanted))}


@app.delete("/api/orgs/groups/{address}")
def org_remove_group(address: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove a group.")
    _org_ref(str(org.get("domain")), f"groups/{_group_key(address)}").delete()
    return {"status": "removed", "address": address}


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


@app.get("/api/orgs/blocklist")
def org_list_blocked(user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    entries = _block_entries(str(org.get("domain")))
    rows = []
    for key, item in entries.items():
        if not isinstance(item, dict):
            continue
        rows.append({"value": item.get("value", key), "kind": item.get("kind", "address"),
                     "createdAt": item.get("createdAt", "")})
    rows.sort(key=lambda r: r["value"])
    return {"domain": org.get("domain"), "blocked": rows, "total": len(rows)}


@app.post("/api/orgs/blocklist")
def org_add_blocked(payload: BlockRequest, user=Depends(verify_firebase_user)):
    """Stop mail from one sender, or from a whole company, before it reaches anyone."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can block a sender.")
    value = (payload.value or "").strip().lower().lstrip("@")
    if not value or "@" not in value and "." not in value:
        raise HTTPException(status_code=400, detail="Give an address like ravi@example.com, or a domain like example.com.")
    if "@" in value and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        raise HTTPException(status_code=400, detail="That is not an address.")
    kind = "address" if "@" in value else "domain"
    _org_ref(str(org.get("domain")), f"blocked/{rtdb_safe_key(value)}").set({
        "value": value, "kind": kind, "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "blocked", "value": value, "kind": kind}


@app.delete("/api/orgs/blocklist/{value}")
def org_remove_blocked(value: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change this list.")
    _org_ref(str(org.get("domain")), f"blocked/{rtdb_safe_key(value)}").delete()
    return {"status": "allowed", "value": value}


@app.get("/api/orgs/members/{address}/activity")
def org_member_activity(address: str, user=Depends(verify_firebase_user)):
    """What happened in one mailbox: counts and times, never a subject or a body.

    The owner runs the company, so they may see that a mailbox is busy or quiet. They may
    not see what was said, and nothing here can carry a word of it.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    address = (address or "").strip().lower()
    member = _org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    days = own_ref(address, "activity/days").get() or {}
    recent = own_ref(address, "activity/recent").get() or {}
    if not isinstance(days, dict):
        days = {}
    if not isinstance(recent, dict):
        recent = {}
    events = []
    if isinstance(recent, dict):
        for _key, item in recent.items():
            if isinstance(item, dict):
                events.append({"kind": item.get("kind", ""), "detail": item.get("detail", ""), "at": item.get("at", "")})
    events.sort(key=lambda e: str(e.get("at") or ""), reverse=True)
    today = datetime.now(timezone.utc).date().isoformat()
    return {
        "address": address,
        "today": days.get(today, {}) if isinstance(days, dict) else {},
        "days": days if isinstance(days, dict) else {},
        "recent": events[:30],
        "lastSignIn": (read_profile(address) or {}).get("lastLoginAt", ""),
    }


class AliasRequest(BaseModel):
    alias: str = ""


@app.get("/api/orgs/members/{address}/aliases")
def org_list_aliases(address: str, user=Depends(verify_firebase_user)):
    """The second names one person answers to, on the company's own domain."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")
    stored = own_ref(address, "aliases").get() or {}
    rows = []
    if isinstance(stored, dict):
        for _key, item in stored.items():
            if isinstance(item, dict) and item.get("address"):
                rows.append({"address": item.get("address"), "createdAt": item.get("createdAt", "")})
    rows.sort(key=lambda r: r["address"])
    return {"address": address, "aliases": rows, "total": len(rows)}


@app.post("/api/orgs/members/{address}/aliases")
def org_add_alias(address: str, payload: AliasRequest, user=Depends(verify_firebase_user)):
    """Give one person a second address. It delivers to them, and never to anyone else."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add an alias.")
    domain = str(org.get("domain") or "")
    address = (address or "").strip().lower()
    member = _org_ref(domain, f"members/{rtdb_safe_key(address)}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    local = (payload.alias or "").strip().lower().split("@")[0]
    if not local or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,40}", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots and dashes for the second name.")
    alias = f"{local}@{domain}"
    if alias == address:
        raise HTTPException(status_code=400, detail="That is already their address.")
    if _address_index_get(alias):
        raise HTTPException(status_code=409, detail="That address is already taken.")

    own_ref(address, f"aliases/{rtdb_safe_key(alias)}").set({
        "address": alias, "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    _address_index_set(alias, address, kind="alias", domain=domain)
    return {"status": "added", "alias": alias, "for": address}


@app.delete("/api/orgs/members/{address}/aliases/{alias}")
def org_remove_alias(address: str, alias: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove an alias.")
    address = (address or "").strip().lower()
    alias = (alias or "").strip().lower()
    own_ref(address, f"aliases/{rtdb_safe_key(alias)}").delete()
    _address_index_release(alias)
    return {"status": "removed", "alias": alias}


class VacationRequest(BaseModel):
    on: bool = False
    message: str = ""
    until: str = ""


@app.post("/api/orgs/members/{address}/vacation")
def org_set_vacation(address: str, payload: VacationRequest, user=Depends(verify_firebase_user)):
    """An out of office reply, set for one person by the owner.

    It answers once to each sender per day, and never answers a machine, so two mailboxes
    on holiday cannot talk to each other for ever.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    record["vacation"] = {
        "on": bool(payload.on),
        "message": (payload.message or "").strip()[:600],
        "until": (payload.until or "").strip()[:10],
        "setBy": uid,
        "setAt": datetime.now(timezone.utc).isoformat(),
    }
    write_profile(address, record)
    return {"address": address, **record["vacation"]}


@app.get("/api/orgs/members/{address}/vacation")
def org_get_vacation(address: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    stored = record.get("vacation") or {}
    return {"address": address, **{k: stored.get(k, "" if k != "on" else False) for k in ("on", "message", "until")}}


class PolicyRequest(BaseModel):
    scope: str = ""            # "anyone" or "internal"
    outsideLimit: int | None = None


@app.post("/api/orgs/members/{address}/policy")
def org_set_policy(address: str, payload: PolicyRequest, user=Depends(verify_firebase_user)):
    """What one person is allowed to do with their mail, set by the owner.

    Two things, and both are about sending: who they may write to, and how many outside
    mails a day. Nothing here touches what they can read.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    policy = record.get("policy") if isinstance(record.get("policy"), dict) else {}
    scope = (payload.scope or "").strip().lower()
    if scope:
        if scope not in ("anyone", "internal"):
            raise HTTPException(status_code=400, detail="Say anyone or internal.")
        policy["scope"] = scope
    if payload.outsideLimit is not None:
        limit = int(payload.outsideLimit)
        if limit < 0 or limit > 2000:
            raise HTTPException(status_code=400, detail="Give a daily number between 0 and 2000.")
        policy["outsideLimit"] = limit
    policy["setBy"] = uid
    policy["setAt"] = datetime.now(timezone.utc).isoformat()
    record["policy"] = policy
    write_profile(address, record)
    return {"address": address, **policy}


@app.get("/api/orgs/members/{address}/policy")
def org_get_policy(address: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    policy = record.get("policy") if isinstance(record.get("policy"), dict) else {}
    return {
        "address": address,
        "scope": policy.get("scope", "anyone"),
        "outsideLimit": int(policy.get("outsideLimit", 0) or 0),
    }


class SecurityRequest(BaseModel):
    minLength: int | None = None
    needNumber: bool | None = None
    needSymbol: bool | None = None
    requireCode: bool | None = None


@app.get("/api/orgs/security")
def org_get_security(user=Depends(verify_firebase_user)):
    """The rules this company sets for its people's passwords and sign in."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "security").get() or {}
    if not isinstance(stored, dict):
        stored = {}
    return {
        "domain": org.get("domain"),
        "minLength": int(stored.get("minLength", 8) or 8),
        "needNumber": bool(stored.get("needNumber", True)),
        "needSymbol": bool(stored.get("needSymbol", False)),
        "requireCode": bool(stored.get("requireCode", False)),
    }


@app.post("/api/orgs/security")
def org_set_security(payload: SecurityRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change this.")
    domain = str(org.get("domain") or "")
    current = _org_ref(domain, "security").get() or {}
    if not isinstance(current, dict):
        current = {}
    if payload.minLength is not None:
        if payload.minLength < 6 or payload.minLength > 40:
            raise HTTPException(status_code=400, detail="Give a length between 6 and 40.")
        current["minLength"] = int(payload.minLength)
    if payload.needNumber is not None:
        current["needNumber"] = bool(payload.needNumber)
    if payload.needSymbol is not None:
        current["needSymbol"] = bool(payload.needSymbol)
    if payload.requireCode is not None:
        current["requireCode"] = bool(payload.requireCode)
    current["setBy"] = uid
    current["setAt"] = datetime.now(timezone.utc).isoformat()
    _org_ref(domain, "security").set(current)
    return {"domain": domain, **{k: current.get(k) for k in ("minLength", "needNumber", "needSymbol", "requireCode")}}


class SignInCodeRequest(BaseModel):
    address: str = ""


class SignInVerifyRequest(BaseModel):
    address: str = ""
    code: str = ""


@app.post("/api/auth/signin-code")
def send_signin_code(payload: SignInCodeRequest):
    """A six digit code, mailed to the recovery address, when the company asks for one.

    The person has already proved the password. This proves the second thing: that the
    person reading the mailbox is the person who owns the recovery address.
    """
    address = (payload.address or "").strip().lower()
    if "@" not in address:
        raise HTTPException(status_code=400, detail="That is not an address.")
    profile = read_profile(address) or {}
    company = str(profile.get("orgDomain") or "")
    policy = (_org_ref(company, "security").get() if company else {}) or {}
    if not isinstance(policy, dict) or not policy.get("requireCode"):
        return {"required": False}

    recovery = str(profile.get("recoveryEmail") or "").strip().lower()
    if "@" not in recovery:
        raise HTTPException(status_code=400,
                            detail="Your company asks for a code, but no recovery address is set. Ask the owner.")

    take_slot(own_path(address, "limits/signinCode"), max_count=5, window_seconds=3600)
    code = f"{secrets.randbelow(900000) + 100000}"
    own_ref(address, "signInCode").set({
        "hash": hashlib.sha256(code.encode("utf-8")).hexdigest(),
        "at": datetime.now(timezone.utc).isoformat(),
        "tries": 0,
    })
    masked = recovery[0] + "***" + recovery[recovery.find("@"):]
    try:
        send_via_brevo(
            "Eyemail", f"no-reply@{DOMAIN_NAME}", recovery,
            "Your Eyemail sign in code",
            f"Your code is {code}.\n\nIt works for ten minutes, and once.\n\n"
            "If you did not try to sign in, change your password now.",
        )
    except Exception as error:
        print(f"[signin] could not mail the code: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The code could not be sent just now. Try again.")
    return {"required": True, "sentTo": masked}


@app.post("/api/auth/signin-verify")
def verify_signin_code(payload: SignInVerifyRequest):
    address = (payload.address or "").strip().lower()
    code = (payload.code or "").strip()
    stored = own_ref(address, "signInCode").get() or {}
    if not isinstance(stored, dict) or not stored.get("hash"):
        raise HTTPException(status_code=400, detail="Ask for a new code.")
    try:
        when = datetime.fromisoformat(str(stored.get("at")).replace("Z", "+00:00"))
    except Exception:
        when = datetime.now(timezone.utc)
    if (datetime.now(timezone.utc) - when).total_seconds() > 600:
        own_ref(address, "signInCode").delete()
        raise HTTPException(status_code=400, detail="That code has expired. Ask for a new one.")
    tries = int(stored.get("tries", 0) or 0) + 1
    if tries > 6:
        own_ref(address, "signInCode").delete()
        raise HTTPException(status_code=429, detail="Too many tries. Ask for a new code.")
    own_ref(address, "signInCode/tries").set(tries)
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != stored.get("hash"):
        raise HTTPException(status_code=400, detail="That code is not right.")
    own_ref(address, "signInCode").delete()
    return {"status": "ok"}


class ImportRequest(BaseModel):
    addresses: list[str] = []


@app.post("/api/orgs/members/import")
def org_import_members(payload: ImportRequest, user=Depends(verify_firebase_user)):
    """Make many mailboxes from a list, in one go.

    Each name goes through the same checks as one made by hand: the plan must be paid, the
    address must be free, and a password stays unknown until the person sets their own.
    Nothing here is all-or-nothing: what can be made is made, and what cannot is reported.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add people.")

    plan = str(org.get("plan") or "").strip().lower()
    if plan not in ("basic", "business"):
        raise HTTPException(status_code=402,
                            detail="Buy a plan first. No mailbox can be made until the plan is paid.")

    domain = str(org.get("domain") or "").lower()
    wanted = []
    seen = set()
    for raw in payload.addresses or []:
        name = str(raw or "").strip().lower()
        if not name:
            continue
        if "@" not in name:
            name = f"{name}@{domain}"
        if name in seen:
            continue
        seen.add(name)
        wanted.append(name)

    if not wanted:
        raise HTTPException(status_code=400, detail="Give at least one name.")
    if len(wanted) > 200:
        raise HTTPException(status_code=400, detail="Two hundred at a time, please.")

    made, skipped = [], []
    for address in wanted:
        local = address.split("@")[0]
        if not address.endswith("@" + domain):
            skipped.append({"address": address, "why": f"not on {domain}"})
            continue
        if not re.match(r"^[a-z0-9][a-z0-9._-]{1,29}$", local):
            skipped.append({"address": address, "why": "not a usable name"})
            continue
        if _address_index_get(address):
            skipped.append({"address": address, "why": "already taken"})
            continue
        try:
            auth.create_user(uid=address, email=address, password=secrets.token_urlsafe(24),
                             display_name=local, email_verified=True)
        except auth.EmailAlreadyExistsError:
            skipped.append({"address": address, "why": "already has a login"})
            continue
        except Exception as error:
            skipped.append({"address": address, "why": f"could not make the login: {error}"})
            continue

        now_iso = datetime.now(timezone.utc).isoformat()
        write_profile(address, {
            "name": local, "email": address, "accountType": "business",
            "plan": plan, "orgDomain": domain, "status": "invited",
            "storageUsedBytes": 0, "createdAt": now_iso,
        })
        _org_ref(domain, f"members/{rtdb_safe_key(address)}").set({
            "address": address, "role": "employee", "status": "invited",
            "addedAt": now_iso, "usedBytes": 0,
        })
        _address_index_set(address, address, kind="mailbox", domain=domain)
        made.append(address)

    return {"made": made, "skipped": skipped, "total": len(wanted)}


class CatchAllRequest(BaseModel):
    address: str = ""


@app.get("/api/orgs/catchall")
def org_get_catchall(user=Depends(verify_firebase_user)):
    """The mailbox that takes mail sent to a name that does not exist."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "catchAll").get() or ""
    return {"domain": org.get("domain"), "address": str(stored or "")}


@app.post("/api/orgs/catchall")
def org_set_catchall(payload: CatchAllRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    domain = str(org.get("domain") or "")
    address = (payload.address or "").strip().lower()
    if not address:
        _org_ref(domain, "catchAll").delete()
        return {"domain": domain, "address": ""}
    if "@" not in address:
        address = f"{address}@{domain}"
    if not _address_index_get(address):
        raise HTTPException(status_code=400, detail="That mailbox does not exist yet. Make it first.")
    _org_ref(domain, "catchAll").set(address)
    return {"domain": domain, "address": address}


@app.get("/api/orgs/overview")
def org_overview(user=Depends(verify_firebase_user)):
    """One screen for the owner: how many people, how much space, and how the week went.

    Counts and days only. Nothing here can read a subject or a body, and an employee is not
    allowed this view at all.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner sees the whole company.")

    domain = str(org.get("domain") or "")
    members = org.get("members") if isinstance(org.get("members"), dict) else {}
    people = [m for m in members.values() if isinstance(m, dict)]
    storage = org.get("storage") if isinstance(org.get("storage"), dict) else {}

    # The last seven days, counted from what each mailbox recorded for itself.
    days = []
    today = datetime.now(timezone.utc).date()
    for back in range(6, -1, -1):
        day = (today - timedelta(days=back)).isoformat()
        received = sent = 0
        for member in people:
            address = str(member.get("address") or "")
            if not address:
                continue
            counter = own_ref(address, f"activity/days/{day}").get() or {}
            if isinstance(counter, dict):
                received += int(counter.get("received", 0) or 0)
                sent += int(counter.get("sent", 0) or 0)
        days.append({"day": day, "received": received, "sent": sent})

    busiest = sorted(people, key=lambda m: int(m.get("usedBytes", 0) or 0), reverse=True)[:5]

    return {
        "domain": domain,
        "plan": str(org.get("plan") or "pending"),
        "people": len(people),
        "active": len([m for m in people if str(m.get("status") or "") == "active"]),
        "invited": len([m for m in people if str(m.get("status") or "") != "active"]),
        "suspended": len([m for m in people if str(m.get("status") or "") == "suspended"]),
        "usedBytes": int(storage.get("usedBytes", 0) or 0),
        "limitBytes": int(storage.get("limitBytes", 0) or 0),
        "days": days,
        "busiest": [
            {"address": str(m.get("address") or ""), "usedBytes": int(m.get("usedBytes", 0) or 0)}
            for m in busiest
        ],
        "weekReceived": sum(d["received"] for d in days),
        "weekSent": sum(d["sent"] for d in days),
    }


class SignatureRequest(BaseModel):
    text: str = ""


@app.get("/api/orgs/members/{address}/signature")
def org_get_signature(address: str, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    return {"address": address, "text": str(record.get("signature") or "")}


@app.post("/api/orgs/members/{address}/signature")
def org_set_signature(address: str, payload: SignatureRequest, user=Depends(verify_firebase_user)):
    """The line every mail from one person ends with, written by the owner.

    A company's own words belong on its own mail, and nobody has to type them again.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")
    text = (payload.text or "").strip()[:600]
    record = read_profile(address) or {}
    record["signature"] = text
    write_profile(address, record)
    return {"address": address, "text": text}


@app.get("/api/orgs/storage")
def org_storage(user=Depends(verify_firebase_user)):
    """The company's one space, and each person's share of it. The owner's screen reads this."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has a company space.")
    storage = org.get("storage") or {}
    members = org.get("members") or {}
    is_owner = str(org.get("ownerUid") or "") == uid
    if not is_owner:
        mine = (members.get(rtdb_safe_key(uid)) or {})
        return {
            "domain": org.get("domain"),
            "isOwner": False,
            "plan": org.get("plan", "pending"),
            "limitBytes": 0,
            "usedBytes": int(mine.get("usedBytes") or 0),
            "members": [],
        }
    profile = read_profile(uid)
    return {
        "domain": org.get("domain"),
        "isOwner": True,
        "plan": org.get("plan") or profile.get("plan", "pending"),
        "planEndsAt": profile.get("planEndsAt", ""),
        "limitBytes": int(storage.get("limitBytes") or 0),
        "usedBytes": int(storage.get("usedBytes") or 0),
        "members": [
            {
                "address": str((row or {}).get("address") or key.replace(",", ".")),
                "role": str((row or {}).get("role") or "employee"),
                "usedBytes": int((row or {}).get("usedBytes") or 0),
            }
            for key, row in members.items()
            if isinstance(row, dict)
        ],
    }


@app.get("/api/domains")
def list_domains(user=Depends(verify_firebase_user)):
    """Every domain this account has added, with its records and its state.

    Without this the screen opened empty every time, so a domain added yesterday looked
    as if it had never been added.
    """
    uid = user["uid"]
    stored = own_ref(uid, "domains").get() or {}
    if not isinstance(stored, dict) or not stored:
        pointers = rtdb.reference("domains").get() or {}
        recovered = {}
        if isinstance(pointers, dict):
            for key, value in pointers.items():
                owner = str((value or {}).get("ownerUid") or "") if isinstance(value, dict) else ""
                if owner == uid:
                    recovered[key] = {
                        "domain": key.replace(",", "."),
                        "ownerUid": uid,
                        "verified": False,
                        "createdAt": "",
                        "provider": ses.provider(),
                        "dnsRecords": [],
                    }
        if recovered:
            stored = recovered
    rows = []
    if isinstance(stored, dict):
        for key, item in list(stored.items()):
            if not isinstance(item, dict) or not item.get("domain"):
                continue
            # A domain added before the switch still carries the old road's records. They are
            # made again for the road in use, so nobody is shown records that cannot work.
            if str(item.get("provider", "")) != ses.provider() and ses.provider() == "ses":
                try:
                    fresh = ses.create_identity(item["domain"])
                    fresh.append({
                        "type": "TXT",
                        "host": "@",
                        "value": next(
                            (r["value"] for r in item.get("dnsRecords", [])
                             if str(r.get("value", "")).startswith("eyemail-verify=")),
                            "",
                        ),
                        "status": "pending",
                    })
                    item["dnsRecords"] = [r for r in fresh if r.get("value")]
                    item["provider"] = "ses"
                    item["verified"] = False
                    own_ref(uid, f"domains/{key}").set(item)
                except Exception as error:
                    print(f"[domains] refresh failed domain={item.get('domain')} {error}", flush=True)
            rows.append({
                "domain": item["domain"],
                "verified": bool(item.get("verified")),
                "provider": str(item.get("provider", "")),
                "createdAt": item.get("createdAt", ""),
                "checkedAt": item.get("checkedAt", ""),
                "dnsRecords": item.get("dnsRecords", []),
            })
    rows.sort(key=lambda r: r["domain"])
    return {"domains": rows, "provider": ses.provider()}


class RemoveDomainRequest(BaseModel):
    domain: str = ""


@app.post("/api/domains/remove")
def remove_business_domain(payload: RemoveDomainRequest, user=Depends(verify_firebase_user)):
    """Give a domain back, so it can be added again by anyone.

    Both records go: the copy inside the account, and the one line at the top that says who
    owns it. A domain left half removed is worse than one never added.
    """
    uid = user["uid"]
    domain = payload.domain.strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="Which domain?")
    safe_dom = rtdb_safe_key(domain)

    shared = rtdb.reference(f"domains/{safe_dom}").get()
    owner = (shared or {}).get("ownerUid") if isinstance(shared, dict) else None
    if owner and owner != uid:
        raise HTTPException(status_code=403, detail="This domain belongs to another account.")

    own_ref(uid, f"domains/{safe_dom}").delete()
    rtdb.reference(f"domains/{safe_dom}").delete()
    if ses.configured():
        ses.delete_identity(domain)
    return {"status": "removed", "domain": domain}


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


@app.post("/api/domains/check")
def check_business_domain(payload: DomainCheckRequest, user=Depends(verify_firebase_user)):
    """Look the domain up for real, and say which record is still missing.

    Until this existed a domain could be added and never became verified, so the records
    the app showed were never confirmed and mail always left as eyemail.in. The check is
    what turns a promise into a fact.
    """
    uid = user["uid"]
    domain = payload.domain.strip().lower()
    safe_dom = rtdb_safe_key(domain)
    own_ref = own_ref(uid, f"domains/{safe_dom}")
    record = own_ref.get()
    if not record:
        raise HTTPException(status_code=404, detail="Add the domain first.")
    if str(record.get("ownerUid", uid)) != uid:
        raise HTTPException(status_code=403, detail="This domain belongs to another account.")

    wanted_token = ""
    for item in record.get("dnsRecords", []):
        if item.get("type") == "TXT" and str(item.get("value", "")).startswith("eyemail-verify="):
            wanted_token = str(item.get("value"))
            break

    txts = dns_lookup("TXT", domain)
    mxs = dns_lookup("MX", domain)
    spfs = [t for t in txts if t.lower().startswith("v=spf1")]

    on_amazon = ses.provider() == "ses"

    token_ok = bool(wanted_token) and any(wanted_token in t for t in txts)
    if on_amazon:
        mx_ok = any("inbound-smtp." in m and "amazonaws.com" in m for m in mxs)
        spf_ok = any("amazonses.com" in t.lower() for t in spfs)
    else:
        mx_ok = any(m.endswith("cloudflare.net") or m.endswith("mx.cloudflare.net") for m in mxs)
        spf_ok = any("brevo" in t.lower() for t in spfs)

    # The three CNAME records are what Amazon actually needs before it will send as the domain.
    cnames = []
    for item in record.get("dnsRecords", []):
        if item.get("type") == "CNAME":
            cnames.extend(dns_lookup("CNAME", str(item.get("host", ""))))
    dkim_hosts = [
        item.get("host", "")
        for item in record.get("dnsRecords", [])
        if item.get("type") == "CNAME"
    ]
    dkim_ok = True
    if on_amazon and dkim_hosts:
        dkim_ok = all(
            any(c.startswith(host.split(".")[0]) for c in cnames) for host in dkim_hosts
        )

    for item in record.get("dnsRecords", []):
        if item.get("type") == "TXT" and str(item.get("value", "")).startswith("eyemail-verify="):
            item["status"] = "found" if token_ok else "pending"
        elif item.get("type") == "MX":
            item["status"] = "found" if mx_ok else "pending"
        elif item.get("type") == "TXT" and "spf1" in str(item.get("value", "")).lower():
            item["status"] = "found" if spf_ok else "pending"
        elif item.get("type") == "CNAME":
            own = dns_lookup("CNAME", str(item.get("host", "")))
            item["status"] = "found" if own else "pending"

    verified = token_ok and mx_ok and spf_ok and dkim_ok
    record["verified"] = verified
    record["checkedAt"] = datetime.now(timezone.utc).isoformat()
    if verified:
        record["verifiedAt"] = record.get("checkedAt")
    own_ref.set(record)

    missing = []
    if not token_ok:
        missing.append("the verification TXT record")
    if not mx_ok:
        missing.append("the MX record")
    if not spf_ok:
        missing.append("the SPF record")
    if not dkim_ok:
        missing.append("the three DKIM records")

    return {
        "domain": domain,
        "verified": verified,
        "missing": missing,
        "dnsRecords": record.get("dnsRecords", []),
        # Said plainly, because it is the one step this server cannot do for them.
        # Said plainly, and only about the road that is actually carrying mail.
        "note": (
            "Records found. This domain now sends and receives on its own."
            if on_amazon
            else "Records found. Add this domain in Brevo and authenticate it there, "
                 "or mail will still leave as eyemail.in."
        )
        if verified else "",
    }


# ==============================================================================
# 1b. ADDRESSES (every address that belongs to an account, in one place)
# ==============================================================================
class AddressRequest(BaseModel):
    address: str = ""


def _safe_address(address: str) -> str:
    """One key per address, with the dot written the way the database allows."""
    return rtdb_safe_key(address)


def _address_index_set(address: str, uid: str, kind: str = "mailbox", domain: str = ""):
    address = (address or "").strip().lower()
    if "@" not in address:
        return
    rtdb.reference(f"addresses/{_safe_address(address)}").set({
        "address": address,
        "uid": uid,
        "kind": kind,
        "domain": domain or address.split("@")[-1],
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })


def _address_index_get(address: str):
    """The account an address belongs to, or None. This is what receiving reads."""
    entry = rtdb.reference(f"addresses/{_safe_address(address)}").get()
    if isinstance(entry, dict) and entry.get("uid"):
        return str(entry["uid"])
    return None


def _address_index_release(uid: str) -> int:
    """Give every address of this account back, so the names can be used again."""
    released = 0
    try:
        mine = own_ref(uid, "addresses").get() or {}
        if isinstance(mine, dict):
            for _key, item in list(mine.items()):
                address = str((item or {}).get("address") or "")
                if address and _address_index_get(address) == uid:
                    rtdb.reference(f"addresses/{_safe_address(address)}").delete()
                    released += 1
    except Exception as error:
        print(f"[addresses] release failed uid={uid} {error}", flush=True)
    return released


@app.get("/api/addresses")
def list_addresses(user=Depends(verify_firebase_user)):
    """Every address this account can send as and receive on."""
    uid = user["uid"]
    stored = own_ref(uid, "addresses").get() or {}
    rows = []
    if isinstance(stored, dict):
        for item in stored.values():
            if isinstance(item, dict) and item.get("address"):
                rows.append({
                    "address": item["address"],
                    "kind": item.get("kind", "mailbox"),
                    "domain": item.get("domain", ""),
                })
    profile = read_profile(uid)
    main_address = str(profile.get("email") or "").lower()
    if main_address and not any(r["address"] == main_address for r in rows):
        rows.insert(0, {"address": main_address, "kind": "mailbox", "domain": DOMAIN_NAME})
    rows.sort(key=lambda r: (r["kind"] != "mailbox", r["address"]))
    return {"addresses": rows}


@app.post("/api/addresses/add")
def add_address(payload: AddressRequest, user=Depends(verify_firebase_user)):
    """An address on a domain this account has verified, or an alias on our own domain."""
    uid = user["uid"]
    address = payload.address.strip().lower()
    if not re.match(r"^[a-z0-9._+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$", address):
        raise HTTPException(status_code=400, detail="That is not a complete address.")
    _local, _, domain = address.partition("@")

    profile = read_profile(uid)
    account_kind = str((read_profile(uid)).get("accountType") or "personal").lower()
    own_domain = domain == DOMAIN_NAME
    if account_kind != "business" and not own_domain:
        raise HTTPException(
            status_code=403,
            detail="A personal mailbox holds addresses on eyemail.in only.",
        )
    verified = False
    if not own_domain:
        record = own_ref(uid, f"domains/{rtdb_safe_key(domain)}").get()
        verified = bool(isinstance(record, dict) and record.get("verified"))

    if not own_domain and not verified:
        raise HTTPException(
            status_code=400,
            detail="Add and verify that domain first, then an address on it.",
        )

    existing = _address_index_get(address)
    if existing and existing != uid:
        raise HTTPException(status_code=409, detail="That address is already taken.")

    main_address = str(profile.get("email") or "").lower()
    kind = "mailbox" if address == main_address else "alias"

    _address_index_set(address, uid, kind=kind, domain=domain)
    rtdb.reference(f"users/{user_node(uid)}/addresses/{_safe_address(address)}").set({
        "address": address,
        "kind": kind,
        "domain": domain,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "added", "address": address, "kind": kind}


@app.post("/api/addresses/remove")
def remove_address(payload: AddressRequest, user=Depends(verify_firebase_user)):
    """Give one address back. The main address cannot be removed, only the account."""
    uid = user["uid"]
    address = payload.address.strip().lower()
    profile = read_profile(uid)
    if address == str(profile.get("email") or "").lower():
        raise HTTPException(status_code=400, detail="That is the address you sign in with.")
    if _address_index_get(address) != uid:
        raise HTTPException(status_code=404, detail="That address is not on this account.")
    rtdb.reference(f"addresses/{_safe_address(address)}").delete()
    rtdb.reference(f"users/{user_node(uid)}/addresses/{_safe_address(address)}").delete()
    return {"status": "removed", "address": address}


# ==============================================================================
# 5. SEND EMAIL (Firestore Emails + Realtime DB Quota & Routing)
# ==============================================================================
@app.post("/api/send-email")
def send_email(payload: SendEmailRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    user_ref = rtdb.reference(root_path(uid))
    user_data = read_profile(uid)

    if not user_data:
        raise HTTPException(status_code=404, detail="Sender Eyemail profile not found")

    sender_email = user_data.get("email", "").lower()
    sender_name = user_data.get("name", sender_email.split("@")[0])

    # The address the person chose, if they own it. This is the only place that decides.
    chosen = (payload.fromAddress or "").strip().lower()
    if chosen and _address_index_get(chosen) == uid:
        sender_email = chosen
        sender_name = sender_name or chosen.split("@")[0]

    # A verified domain is the person's own name on their mail. Until one is verified the
    # address stays on eyemail.in, which is what actually works today.
    domains = user_data.get("domains") or {}
    if isinstance(domains, dict) and not chosen:
        for _key, dom in domains.items():
            if not isinstance(dom, dict) or not dom.get("verified"):
                continue
            local = sender_email.split("@")[0]
            candidate = f"{local}@{str(dom.get('domain', '')).lower()}"
            if "@" in candidate and not candidate.endswith("@"):
                sender_email = candidate
                break
    # A business mailbox is never free. Until its company has paid, it does not send, and
    # it says so, rather than quietly using the personal limits.
    if str(user_data.get("accountType") or "").lower() == "business":
        company = str(user_data.get("orgDomain") or "")
        company_plan = str((_org_ref(company, "plan").get() if company else "") or "").lower()
        own_plan = str(user_data.get("plan") or "").lower()
        if company_plan in ("", "pending", "free") and own_plan in ("", "pending", "free"):
            raise HTTPException(
                status_code=402,
                detail="This mailbox waits for its plan. The owner pays on the Payments screen, "
                       "and mail starts the moment it is confirmed.",
            )

    if user_data.get("outgoing") is False:
        raise HTTPException(
            status_code=403,
            detail="Sending is switched off for this mailbox by its owner. Ask them to switch it on.",
        )
    if str(user_data.get("status") or "").lower() == "suspended":
        raise HTTPException(
            status_code=403,
            detail="This mailbox is suspended by its owner, so it cannot send. Ask them to switch it back on.",
        )

    user_plan = user_data.get("plan", "free")
    current_used = int(user_data.get("storageUsedBytes", 0))

    to_email = payload.to.strip().lower()
    subject = payload.subject.strip() or "(No Subject)"
    body = payload.body.strip()
    signature = str((read_profile(uid) or {}).get("signature") or "").strip()
    if signature and signature not in body:
        body = f"{body}\n\n{signature}"

    if not body:
        raise HTTPException(status_code=400, detail="Email body cannot be empty")

    # Cc and Bcc, cleaned, de-duplicated and never the sender itself
    def clean_addrs(items):
        out, seen = [], set()
        for raw in items:
            addr = str(raw).strip().lower()
            if not addr or addr in seen or addr == sender_email:
                continue
            seen.add(addr)
            out.append(addr)
        return out

    cc_list = clean_addrs(payload.cc)
    bcc_list = clean_addrs(payload.bcc)
    if to_email in cc_list or to_email in bcc_list:
        cc_list = [a for a in cc_list if a != to_email]
        bcc_list = [a for a in bcc_list if a != to_email]

    all_recipients = [to_email] + cc_list + bcc_list
    if len(all_recipients) > 20:
        raise HTTPException(status_code=400, detail="Too many recipients (max 20).")

    # An address with no @ used to be handed to the mail provider, which answered with a
    # raw error about a field the person never typed. Say which address is wrong instead.
    def looks_like_address(addr: str) -> bool:
        if addr.count("@") != 1:
            return False
        local, _, domain = addr.partition("@")
        return bool(local) and "." in domain and not domain.startswith(".") and not domain.endswith(".")

    for addr in all_recipients:
        if not looks_like_address(addr):
            raise HTTPException(
                status_code=400,
                detail=f"'{addr}' is not a complete address. Check the part after the @.",
            )

    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]
    msg_size = len(body.encode("utf-8")) + len(subject.encode("utf-8")) + 256

    def store_message(owner_uid: str, folder: str, is_read: bool, recipient: str):
        fs_db.collection("users").document(owner_uid).collection("emails").add({
            "from": sender_email,
            "fromName": sender_name,
            "to": recipient,
            "cc": cc_list,
            "ccText": ", ".join(cc_list),
            "bcc": bcc_list if folder == "sent" else [],
            "subject": subject,
            "body": body,
            "snippet": snippet,
            "folder": folder,
            "read": is_read,
            "starred": False,
            "timestamp": firestore.SERVER_TIMESTAMP,
            "createdAt": now_iso,
        })

    # Same rule for the sender: old Trash is emptied before the mailbox is called full.
    try:
        if purge_old_trash(uid):
            user_data = read_profile(uid) or user_data
    except Exception as exc:
        print(f"[trash] purge before send failed for {uid}: {exc}", flush=True)

    sender_used, sender_limit, sender_full = storage_state(user_data)
    if sender_full:
        raise HTTPException(
            status_code=507,
            detail=("Your storage is full. Empty Trash or delete some mail, "
                    "and sending works again."),
        )

    # CASE A: every recipient is @eyemail.in -> deliver inside, no Brevo call
    if all(addr.endswith(f"@{DOMAIN_NAME}") for addr in all_recipients):
        for addr in all_recipients:
            target_username = rtdb_safe_key(addr.split("@")[0])
            target_uid = resolve_uid(rtdb.reference(f"usernames/{target_username}").get())
            if not target_uid:
                raise HTTPException(status_code=404, detail=f"Address {addr} does not exist.")

            target_user_ref = rtdb.reference(root_path(target_uid))
            target_profile = read_profile(target_uid) or {}
            target_used = int(target_profile.get("storageUsedBytes", 0))
            # A full mailbox must behave the same whether the mail comes from outside or
            # from another Eyemail address, or the quota means nothing.
            _t_used, _t_limit, target_full = storage_state(target_profile)
            if target_full:
                raise HTTPException(
                    status_code=507,
                    detail=f"The mailbox {addr} is full, so the mail was not delivered.",
                )

            store_message(target_uid, "inbox", False, addr)
            target_user_ref.update({"storageUsedBytes": target_used + msg_size})
            # An Eyemail to Eyemail mail to a company address counts in the pool too.
            _pool = str((target_profile or {}).get("orgDomain") or "")
            if _pool:
                _org_add_used(_pool, addr, msg_size)

            # A mail from another Eyemail user is still mail: it must buzz the phone.
            try:
                send_web_push(target_uid, sender_name or sender_email, subject)
            except Exception:
                pass
            try:
                send_fcm(target_uid, sender_name or sender_email, subject)
            except Exception:
                pass

        store_message(uid, "sent", True, to_email)
        user_ref.update({"storageUsedBytes": current_used + msg_size})
        _log_activity(uid, "sent", to_email)

        return {"status": "sent", "delivery": "internal", "to": to_email,
                "cc": cc_list,
            "ccText": ", ".join(cc_list), "bcc": bcc_list}

    # CASE B: at least one external recipient -> Brevo
    policy = user_data.get("policy") if isinstance(user_data.get("policy"), dict) else {}
    daily_limit = PAID_DAILY_EXTERNAL_LIMIT if user_plan != "free" else FREE_DAILY_EXTERNAL_LIMIT
    if int(policy.get("outsideLimit", 0) or 0) > 0:
        daily_limit = int(policy["outsideLimit"])
    # A company may keep its people writing only to each other. That is the owner's call.
    if str(policy.get("scope") or "anyone").lower() == "internal":
        company = str(user_data.get("orgDomain") or "")
        if company and not to_email.endswith(f"@{company}") and not to_email.endswith(f"@{DOMAIN_NAME}"):
            raise HTTPException(
                status_code=403,
                detail="This mailbox may write only inside the company. Ask the owner to change that.",
            )
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    # One person cannot send faster than this, whatever the daily allowance.
    take_slot(usage_path(uid, "limits/send"), max_count=30, window_seconds=60)
    # Ask first whether the day is already full, then count only after the mail left.
    # Counting before the send meant a Brevo failure burned one of the fifty for nothing.
    count_daily(usage_path(uid, f"daily/{today_str}"), daily_limit, dry_run=True)

    body = _clean_outgoing(body)
    try:
        send_via_brevo(sender_name, sender_email, to_email, subject, body, cc=cc_list, bcc=bcc_list)
    except HTTPException:
        raise
    except Exception as exc:
        text = str(exc).lower()
        if "sender" in text and ("invalid" in text or "not valid" in text or "unauthorized" in text):
            raise HTTPException(
                status_code=400,
                detail=(f"The mail provider will not send from {sender_email} yet. "
                        "Authenticate the domain at Brevo, then try again."),
            )
        raise
    count_daily(usage_path(uid, f"daily/{today_str}"), daily_limit)
    prune_daily(uid)

    store_message(uid, "sent", True, to_email)
    user_ref.update({"storageUsedBytes": current_used + msg_size})

    return {"status": "sent", "delivery": "brevo", "to": to_email,
            "cc": cc_list,
            "ccText": ", ".join(cc_list), "bcc": bcc_list}


# ==============================================================================
# 5b. PERMANENT DELETE (server side, frees the storage counter too)
# ==============================================================================
@app.post("/api/messages/delete")
def delete_messages(payload: DeleteMessagesRequest, user=Depends(verify_firebase_user)):
    uid = user["uid"]
    ids = [str(i).strip() for i in payload.ids if str(i).strip()]

    if not ids:
        raise HTTPException(status_code=400, detail="No messages selected.")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Delete at most 100 messages at a time.")

    coll = fs_db.collection("users").document(uid).collection("emails")
    freed = 0
    deleted = 0

    for message_id in ids:
        ref = coll.document(message_id)
        snapshot = ref.get()
        if not snapshot.exists:
            continue
        data = snapshot.to_dict() or {}
        freed += len((data.get("body") or "").encode("utf-8"))
        freed += len((data.get("subject") or "").encode("utf-8")) + 256
        ref.delete()
        deleted += 1

    if freed:
        user_ref = rtdb.reference(f"users/{user_node(uid)}")
        used = int((user_ref.get() or {}).get("storageUsedBytes", 0))
        user_ref.update({"storageUsedBytes": max(0, used - freed)})

    return {"status": "deleted", "deleted": deleted, "freedBytes": freed}


# ==============================================================================
# 5c. EMPTY TRASH IN ONE CALL
# ==============================================================================
@app.post("/api/messages/empty-trash")
def empty_trash(user=Depends(verify_firebase_user)):
    """Delete everything in Trash and give the space back."""
    uid = user["uid"]
    coll = fs_db.collection("users").document(uid).collection("emails")

    try:
        docs = list(coll.where("folder", "==", "trash").stream())
    except Exception:
        raise HTTPException(status_code=500, detail="Could not read Trash.")

    freed = 0
    deleted = 0
    for doc in docs:
        data = doc.to_dict() or {}
        freed += len((data.get("body") or "").encode()) + len((data.get("subject") or "").encode()) + 256
        try:
            doc.reference.delete()
            deleted += 1
        except Exception as error:
            print(f"[trash] could not delete {doc.id}: {error}", flush=True)

    if freed:
        user_ref = rtdb.reference(f"users/{user_node(uid)}")
        current = int((user_ref.get() or {}).get("storageUsedBytes", 0))
        user_ref.update({"storageUsedBytes": max(0, current - freed)})

    return {"status": "emptied", "deleted": deleted, "freedBytes": freed}


# ==============================================================================
# 6. CLOUDFLARE INBOUND EMAIL WEBHOOK (External Gmail/Yahoo -> Firestore Inbox)
# ==============================================================================
class SesNotification(BaseModel):
    """What Amazon sends when a message reaches the bucket.

    Two shapes arrive in practice: the SNS wrapper (a JSON string in "Message") and the
    plain receipt event. Both are accepted, so a rule can be changed without breaking this.
    """
    Type: str = ""
    Message: str = ""
    receipt: dict = {}
    mail: dict = {}


@app.post("/webhook/ses")
async def ses_inbound_webhook(request: Request, x_eyemail_secret: str = Header(None)):
    """Mail that arrived at a customer's own domain, on its way into the mailbox.

    Amazon puts the raw message in a bucket and tells us where. We read it, work out the
    person it is for, and hand it to the same place the other road hands its mail, so there
    is one path into a mailbox, not two.
    """
    incoming_secret = str(x_eyemail_secret or "").strip()
    expected = os.environ.get("SES_WEBHOOK_SECRET", "") or WEBHOOK_SECRET
    if not expected or not incoming_secret or not secrets.compare_digest(incoming_secret, expected):
        raise HTTPException(status_code=403, detail="Unauthorized.")

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="The notification must be JSON.")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="The notification must be a JSON object.")

    event = body
    if body.get("Type") in ("Notification", "SubscriptionConfirmation") and body.get("Message"):
        if body["Type"] == "SubscriptionConfirmation":
            return {"status": "confirmed"}
        try:
            event = _json.loads(body["Message"])
        except Exception:
            raise HTTPException(status_code=400, detail="The message inside the notification is not JSON.")

    receipt = event.get("receipt") or {}
    mail = event.get("mail") or {}
    action = receipt.get("action") or {}
    bucket = action.get("bucketName") or ""
    key = action.get("objectKey") or ""
    recipients = receipt.get("recipients") or mail.get("destination") or []
    if isinstance(recipients, str):
        recipients = [recipients]
    if not recipients:
        raise HTTPException(status_code=400, detail="The notification names no recipient.")

    raw_text = ""
    if bucket and key:
        try:
            import boto3  # only needed when the bucket road is used
            s3 = boto3.client(
                "s3",
                region_name=os.environ.get("AWS_REGION", "").strip() or None,
                aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", "").strip() or None,
                aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip() or None,
            )
            raw_text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8", "replace")
        except Exception as error:
            print(f"[ses] could not read s3://{bucket}/{key}: {error}", flush=True)
            raise HTTPException(status_code=503, detail="The message could not be read from the bucket.")

    # A message body can also be handed to us directly, which makes a test possible.
    if not raw_text:
        raw_text = str(event.get("raw") or event.get("content") or "")

    if not raw_text:
        raise HTTPException(status_code=400, detail="There was no message to read.")

    msg = Parser(policy=policy.default).parsestr(raw_text)
    from_name, from_addr = parseaddr(msg.get("From", ""))
    subject = _decode_words(msg.get("Subject", "") or "(No Subject)")

    text_body, html_body = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            kind = part.get_content_type()
            if part.get_content_maintype() == "multipart":
                continue
            try:
                content = part.get_content()
            except Exception:
                continue
            if kind == "text/plain" and not text_body:
                text_body = content
            elif kind == "text/html" and not html_body:
                html_body = content
    else:
        try:
            text_body = msg.get_content()
        except Exception:
            text_body = ""

    delivered = 0
    for recipient in recipients:
        _, to_addr = parseaddr(str(recipient))
        to_addr = (to_addr or str(recipient)).strip().lower()
        if "@" not in to_addr:
            continue
        try:
            answer = requests.post(
                f"{CONNECTOR_BASE_URL}/webhook/inbound",
                headers={"X-Webhook-Secret": WEBHOOK_SECRET, "Content-Type": "application/json"},
                json={
                    "from": (from_addr or "").strip().lower(),
                    "to": to_addr,
                    "subject": subject,
                    "text": text_body,
                    "raw": raw_text,
                },
                timeout=20,
            )
            if answer.status_code >= 300:
                print(f"[ses] inbound refused {to_addr}: {answer.status_code} {answer.text[:120]}", flush=True)
                continue
            delivered += 1
        except Exception as error:
            print(f"[ses] could not hand mail for {to_addr} on: {error}", flush=True)

    return {"status": "stored", "delivered": delivered}


@app.post("/webhook/inbound")
async def inbound_email_webhook(request: Request, x_webhook_secret: str = Header(None)):
    """Receives incoming emails forwarded by Cloudflare Email Worker."""
    # A body that is not JSON, or JSON that is not an object, used to crash here and come
    # back as a 500. The mail service retries a 500, so one bad payload became a loop.
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Inbound mail must be JSON.")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Inbound mail must be a JSON object.")

    incoming_secret = str(x_webhook_secret or data.get("secret") or "").strip()

    if not WEBHOOK_SECRET or not incoming_secret or not secrets.compare_digest(incoming_secret, WEBHOOK_SECRET):
        raise HTTPException(status_code=403, detail="Unauthorized inbound webhook request")

    from_raw = data.get("from") or data.get("sender") or ""
    to_raw = data.get("to") or data.get("recipient") or ""
    raw_email = data.get("raw", "")

    _, sender_email = parseaddr(from_raw)
    sender_email = (sender_email or from_raw).strip().lower()
    sender_name = sender_email.split("@")[0] if "@" in sender_email else sender_email

    _, to_email = parseaddr(to_raw)
    to_email = (to_email or to_raw).strip().lower()

    subject = _decode_words((data.get("subject") or "(No Subject)").strip())
    body = _decode_transfer(
        _decode_words((data.get("text") or data.get("body") or "").strip()),
        str(data.get("transferEncoding") or ""),
    )

    incoming_cc = []
    if raw_email:
        try:
            msg = Parser(policy=policy.default).parsestr(raw_email)
            hdr_name, hdr_addr = parseaddr(msg.get("From", ""))
            if hdr_name:
                sender_name = hdr_name.strip()
            if hdr_addr and not sender_email:
                sender_email = hdr_addr.strip().lower()
            if msg.get("Subject"):
                subject = msg.get("Subject").strip() or subject
            if msg.get("Cc"):
                incoming_cc = [
                    addr.strip().lower()
                    for _, addr in getaddresses([msg.get("Cc", "")])
                    if addr and "@" in addr
                ]
            else:
                incoming_cc = []

            extracted_text = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain" and not part.get_filename():
                        extracted_text = part.get_content().strip()
                        if extracted_text:
                            break
            elif msg.get_content_type() == "text/plain":
                extracted_text = msg.get_content().strip()

            if extracted_text:
                body = extracted_text
        except Exception:
            pass

    if not body:
        body = "(Empty message)"

    # Firestore refuses a document over 1 MB, and a refused document is a lost mail.
    # A long mail is cut and labelled, which is honest and keeps the rest.
    limit_bytes = 900_000
    truncated = False
    if len(body.encode("utf-8")) > limit_bytes:
        body = body.encode("utf-8")[:limit_bytes].decode("utf-8", "ignore")
        body += "\n\n[This mail was longer than the mailbox accepts. The rest was not stored.]"
        truncated = True

    indexed_uid = _address_index_get(to_email) if to_email else None

    # A group is one address for a team. Every person in it gets their own copy, so the
    # pool and each person's share stay true, and no one sees another's copy.
    if to_email and not indexed_uid:
        group = _group_lookup(to_email)
        if group:
            _fan_out_group(to_email, group, data, sender_email, sender_name, subject, body)
            return {"status": "group", "to": to_email, "delivered": len(group)}

    # A company's own domain is a real place for mail, and its catch-all may take a name
    # that does not exist. This is decided before anything is refused.
    caught = ""
    catch_domain = to_email.split("@")[-1] if "@" in to_email else ""
    catch_all = ""
    if catch_domain and catch_domain != DOMAIN_NAME:
        try:
            catch_all = rtdb.reference(f"orgs/{rtdb_safe_key(catch_domain)}/catchAll").get() or ""
        except Exception:
            catch_all = ""

    if not to_email or (not indexed_uid and not to_email.endswith(f"@{DOMAIN_NAME}")
                        and not (isinstance(catch_all, str) and "@" in catch_all)):
        raise HTTPException(status_code=400, detail="Invalid recipient domain")

    target_username = rtdb_safe_key(to_email.split("@")[0])
    target_uid = indexed_uid or resolve_uid(rtdb.reference(f"usernames/{target_username}").get())

    if not target_uid and isinstance(catch_all, str) and "@" in catch_all and _address_index_get(catch_all):
        caught = to_email
        to_email = catch_all
        target_uid = _address_index_get(catch_all)
        target_username = rtdb_safe_key(to_email.split("@")[0])

    if not target_uid:
        raise HTTPException(status_code=404, detail=f"Mailbox {to_email} does not exist")

    # Cloudflare retries a delivery when the webhook is slow or the connection drops, and
    # the retry arrived as a second copy of the same mail. One mail, stored once.
    seen_ref = own_ref(target_uid, "seen")
    message_id = str(data.get("messageId") or "").strip()
    if message_id:
        # The mail says what it is. Two different mails never share this, and a retry
        # always does, so the answer here is a fact and not a guess.
        digest = hashlib.sha256(f"id|{message_id}".encode("utf-8")).hexdigest()[:32]
        window = 6 * 3600
    else:
        # No id: fall back to what the mail contains, and keep the window short, because
        # two identical mails a minute apart are two real mails.
        digest = hashlib.sha256(
            f"{sender_email}|{to_email}|{subject}|{len(body)}|{body[:200]}".encode("utf-8")
        ).hexdigest()[:32]
        window = 300
    seen = seen_ref.get() or {}
    if isinstance(seen, dict):
        stamp = seen.get(digest)
        if stamp and (time.time() - float(stamp)) < window:
            return {"status": "duplicate", "to": to_email}

    # Empty the old Trash before asking whether there is room. Otherwise a person who has
    # not opened the app in weeks keeps mail that the terms say is gone after 30 days, and
    # their mailbox answers "full" to a sender for no reason.
    try:
        purge_old_trash(target_uid)
    except Exception as exc:
        print(f"[trash] purge before delivery failed for {target_uid}: {exc}", flush=True)

    target_user_ref = rtdb.reference(root_path(target_uid))
    target_profile = read_profile(target_uid) or {}
    company_for_block = str((target_profile or {}).get("orgDomain") or "")
    if company_for_block:
        why = _blocked_reason(company_for_block, sender_email)
        if why:
            raise HTTPException(status_code=403, detail=why)

    if str(target_profile.get("status") or "").lower() == "suspended" or target_profile.get("incoming") is False:
        raise HTTPException(status_code=403, detail=f"Mailbox {to_email} is not taking mail right now.")

    _used, _limit, target_full = storage_state(target_profile)
    if target_full:
        # The sender is told the mailbox is full instead of losing the mail quietly.
        raise HTTPException(status_code=507, detail=f"Mailbox {to_email} is full.")
    target_used = int(target_profile.get("storageUsedBytes", 0) or 0)

    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]
    msg_size = len(body.encode("utf-8")) + len(subject.encode("utf-8")) + 256

    score, reasons = spam_score(subject, body)
    target_folder = "spam" if score >= SPAM_THRESHOLD else "inbox"

    stored_ref = fs_db.collection("users").document(target_uid).collection("emails").add({
        "from": sender_email,
        "fromName": sender_name or sender_email,
        "to": to_email,
        **({"caughtFrom": caught} if caught else {}),
        "subject": subject,
        "body": body,
        "cc": incoming_cc,
        "ccText": ", ".join(incoming_cc),
        "snippet": snippet,
        "folder": target_folder,
        "read": False,
        "starred": False,
        "timestamp": firestore.SERVER_TIMESTAMP,
        "createdAt": now_iso,
        **({"spamScore": score, "spamReasons": reasons} if target_folder == "spam" else {}),
        **({"truncated": True} if truncated else {}),
    })
    _fresh = read_profile(target_uid) or {}
    _fresh["storageUsedBytes"] = int(_fresh.get("storageUsedBytes", 0) or 0) + msg_size
    write_profile(target_uid, _fresh)
    target_profile = _fresh
    _log_activity(target_uid, "received", sender_email)
    _maybe_vacation_reply(target_uid, to_email, sender_email, subject, target_profile)
    # The company pool is the owner's number, and every mail to a company address counts in it.
    _company = str((target_profile or {}).get("orgDomain") or "")
    if _company:
        _org_add_used(_company, to_email, msg_size)

    # Remember this mail for fifteen minutes, so a retry from the mail service is not
    # stored a second time. Old entries are dropped on the way.
    try:
        keep = {k: v for k, v in (seen if isinstance(seen, dict) else {}).items()
                if time.time() - float(v) < 7 * 3600}
        keep[digest] = time.time()
        seen_ref.set(keep)
    except Exception:
        pass

    # A notification, but only for real mail, never for something filed as junk.
    if target_folder == "inbox":
        # Each channel is tried on its own: a browser push that fails must never
        # stop the phone from being told, and vice versa.
        fcm_sent, fcm_error = 0, ""
        try:
            fcm_sent = send_fcm(target_uid, sender_name or sender_email, subject or "(no subject)",
                                getattr(stored_ref, "id", "") or "")
        except Exception as exc:
            fcm_error = str(exc)[:200]
        try:
            send_web_push(target_uid, sender_name or sender_email, subject or "(no subject)")
        except Exception:
            pass
        # Remember what happened for this mail, so "why no notification" has an answer.
        try:
            rtdb.reference(push_path(target_uid, "last")).set({
                "at": now_iso,
                "subject": subject or "(no subject)",
                "fcmSent": fcm_sent,
                "fcmError": fcm_error,
            })
        except Exception:
            pass

    return {"status": "received", "to": to_email}


# ==============================================================================
# 6b. WEB PUSH (a notification when mail arrives, app closed)
# ==============================================================================
# The address people copy for a connector. Set CONNECTOR_BASE_URL to a name of our own
# (for example https://mcp.eyemail.in) and the host that runs the service stops showing in
# the one place a person reads it. The default keeps today's address working meanwhile.
CONNECTOR_BASE_URL = os.getenv("CONNECTOR_BASE_URL", "https://eyemail-backend.onrender.com").rstrip("/")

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


def send_web_push(uid: str, title: str, body: str, url: str = "/app.html") -> int:
    """One notification to every browser this account subscribed. Returns how many went."""
    if not push_enabled():
        return 0
    try:
        from pywebpush import webpush, WebPushException
    except Exception:
        return 0

    node = user_node(uid)
    stored = rtdb.reference(push_path(uid, "web")).get() or {}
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
                    rtdb.reference(push_path(uid, f"web/{key}")).delete()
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
    tokens = rtdb.reference(push_path(uid, "fcm")).get() or {}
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
                    rtdb.reference(push_path(uid, f"fcm/{key}")).delete()
                except Exception:
                    pass
    return sent


@app.post("/api/push/fcm-subscribe")
def fcm_subscribe(payload: FcmTokenRequest, user=Depends(verify_firebase_user)):
    token = payload.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="No token was sent.")
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
    rtdb.reference(push_path(user["uid"], f"fcm/{key}")).set(token)
    return {"status": "subscribed"}


@app.get("/api/push/last-status")
def push_last_status(user=Depends(verify_firebase_user)):
    """What happened the last time real mail arrived, for this account."""
    record = rtdb.reference(push_path(user["uid"], "last")).get() or {}
    phones = rtdb.reference(push_path(user["uid"], "fcm")).get() or {}
    if not isinstance(record, dict):
        record = {}
    return {
        "at": record.get("at", ""),
        "subject": record.get("subject", ""),
        "fcmSent": record.get("fcmSent", 0),
        "fcmError": record.get("fcmError", ""),
        "phones": len(phones) if isinstance(phones, dict) else 0,
    }


@app.post("/api/push/fcm-test")
def fcm_test(user=Depends(verify_firebase_user)):
    """Send one notification to the caller's own phones, and say exactly what happened."""
    if messaging is None:
        return {"tokens": 0, "sent": 0, "error": "This server has no messaging library."}
    tokens = rtdb.reference(push_path(user["uid"], "fcm")).get() or {}
    if not isinstance(tokens, dict) or not tokens:
        return {"tokens": 0, "sent": 0, "error": "No phone registered for this account."}

    sent = 0
    error = ""
    for key, token in list(tokens.items()):
        if not isinstance(token, str) or not token:
            continue
        try:
            messaging.send(
                messaging.Message(
                    token=token,
                    notification=messaging.Notification(
                        title="Eyemail test",
                        body="If you can read this, push works on this phone.",
                    ),
                    data={
                        "title": "Eyemail test",
                        "body": "If you can read this, push works on this phone.",
                    },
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
            error = str(exc)[:300]
    return {"tokens": len(tokens), "sent": sent, "error": error}


@app.post("/api/push/fcm-unsubscribe")
def fcm_unsubscribe(payload: FcmTokenRequest, user=Depends(verify_firebase_user)):
    key = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()[:24]
    rtdb.reference(push_path(user["uid"], f"fcm/{key}")).delete()
    return {"status": "unsubscribed"}


@app.get("/api/push/public-key")
def push_public_key():
    """The browser needs this to subscribe. It is public by design."""
    if not push_enabled():
        raise HTTPException(status_code=503, detail="Push is not configured on the server yet.")
    return {"key": VAPID_PUBLIC_KEY}


@app.post("/api/push/subscribe")
def push_subscribe(payload: PushSubscriptionRequest, user=Depends(verify_firebase_user)):
    if not push_enabled():
        raise HTTPException(status_code=503, detail="Push is not configured on the server yet.")
    if not payload.endpoint.startswith("https://"):
        raise HTTPException(status_code=400, detail="That subscription does not look right.")
    key = hashlib.sha256(payload.endpoint.encode("utf-8")).hexdigest()[:24]
    rtdb.reference(push_path(user["uid"], f"web/{key}")).set(
        {"endpoint": payload.endpoint, "p256dh": payload.p256dh, "auth": payload.auth}
    )
    return {"status": "subscribed"}


@app.post("/api/push/unsubscribe")
def push_unsubscribe(payload: PushSubscriptionRequest, user=Depends(verify_firebase_user)):
    key = hashlib.sha256(payload.endpoint.encode("utf-8")).hexdigest()[:24]
    rtdb.reference(push_path(user["uid"], f"web/{key}")).delete()
    return {"status": "unsubscribed"}


# ==============================================================================
# 7. INTERNAL OTP BRIDGE (For other Indoworkspace Apps to send OTPs via Eyemail)
# ==============================================================================
@app.post("/api/internal/send-mail")
def internal_send_mail(payload: InternalSendMailRequest, _=Depends(verify_internal_secret)):
    """Allows other Indoworkspace apps to send OTPs/alerts without sharing user accounts."""
    to_email = payload.to.strip().lower()
    subject = payload.subject.strip()
    body = payload.body.strip()
    sender_name = payload.sender_name.strip() or "Indoworkspace Security"
    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]

    # A runaway caller on your side must not be able to flood a mailbox.
    take_slot("system/limits/internal", max_count=120, window_seconds=60)

    if to_email.endswith(f"@{DOMAIN_NAME}"):
        username = rtdb_safe_key(to_email.split("@")[0])
        target_uid = resolve_uid(rtdb.reference(f"usernames/{username}").get())
        if not target_uid:
            raise HTTPException(status_code=404, detail="Eyemail recipient does not exist")

        target_profile = read_profile(target_uid)
        _used, _limit, target_full = storage_state(target_profile)
        if target_full:
            raise HTTPException(status_code=507, detail="Recipient mailbox is full.")
        stored = fs_db.collection("users").document(target_uid).collection("emails").add({
            "from": f"noreply@{DOMAIN_NAME}",
            "fromName": sender_name,
            "to": to_email,
            "subject": subject,
            "body": body,
            "snippet": snippet,
            "folder": "inbox",
            "read": False,
            "starred": False,
            "timestamp": firestore.SERVER_TIMESTAMP,
            "createdAt": now_iso,
        })
        return {"status": "sent", "delivery": "internal_free"}

    send_via_brevo(sender_name, f"noreply@{DOMAIN_NAME}", to_email, subject, body)
    return {"status": "sent", "delivery": "brevo_free"}


# ==============================================================================
# 9b. THE SIGN IN (OAuth for a public listing, beside the address that works)
# ==============================================================================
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


def _oauth_uid_for(token: str):
    """The person behind an OAuth token, or None. Only the hash is looked up."""
    if not token or len(token) < 20:
        return None
    entry = rtdb.reference(f"mcp_oauth_tokens/{mcp_oauth.hash_token(token)}").get()
    if not isinstance(entry, dict):
        return None
    if mcp_oauth.is_expired(entry.get("expiresAt")):
        return None
    return str(entry.get("uid") or "") or None


@app.get("/.well-known/oauth-protected-resource")
def oauth_protected_resource():
    resource, _server = mcp_oauth.documents(_oauth_base())
    return resource


@app.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server():
    _resource, server = mcp_oauth.documents(_oauth_base())
    return server


@app.post("/mcp/oauth/register")
def oauth_register(payload: OAuthRegisterRequest):
    """An app registers itself and gets a client id. No secret: this is a public client."""
    uris = [u.strip() for u in (payload.redirect_uris or []) if str(u).strip().startswith("https://")]
    if not uris:
        raise HTTPException(status_code=400, detail="A redirect address starting with https:// is required.")
    client_id = mcp_oauth.new_client_id()
    rtdb.reference(f"mcp_oauth_clients/{client_id}").set({
        "clientName": (payload.client_name or "An app").strip()[:60],
        "redirectUris": uris[:10],
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {
        "client_id": client_id,
        "client_name": (payload.client_name or "An app").strip()[:60],
        "redirect_uris": uris[:10],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }


@app.get("/mcp/oauth/authorize")
def oauth_authorize_page(request: Request):
    """The address an app sends the browser to.

    A sign in is a GET, because the browser is the one that goes there. Opening it used to
    answer "Method Not Allowed", which is what the person saw. Now it checks the app and the
    return address, and hands the browser to our own allow page with the same details.
    """
    q = request.query_params
    client_id = (q.get("client_id") or "").strip()
    redirect_uri = (q.get("redirect_uri") or "").strip()
    client = rtdb.reference(f"mcp_oauth_clients/{client_id}").get()
    if not isinstance(client, dict):
        return Response(
            content=("<h1>Unknown app</h1><p>Start again from the app you want to connect.</p>"),
            status_code=400, media_type="text/html",
        )
    if redirect_uri not in (client.get("redirectUris") or []):
        return Response(
            content=("<h1>Wrong return address</h1><p>This app did not register that address.</p>"),
            status_code=400, media_type="text/html",
        )

    from urllib.parse import urlencode
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": q.get("state") or "",
        "code_challenge": q.get("code_challenge") or "",
        "code_challenge_method": q.get("code_challenge_method") or "S256",
        "client_name": client.get("clientName") or "An app",
    }
    return RedirectResponse(f"{ALLOW_PAGE_URL}?{urlencode(params)}", status_code=302)


@app.post("/mcp/oauth/authorize")
def oauth_authorize(payload: OAuthAuthorizeRequest, authorization: str = Header(None)):
    """The person pressed Allow, or did not. The app's name is remembered from here on."""
    client = rtdb.reference(f"mcp_oauth_clients/{payload.client_id}").get()
    if not isinstance(client, dict):
        raise HTTPException(status_code=400, detail="Unknown app. Start again from the app.")
    allowed_uris = client.get("redirectUris") or []
    if payload.redirect_uri not in allowed_uris:
        raise HTTPException(status_code=400, detail="That return address is not the one this app registered.")

    def back(**params):
        sep = "&" if "?" in payload.redirect_uri else "?"
        query = "&".join(f"{k}={v}" for k, v in params.items() if v)
        return {"redirect": f"{payload.redirect_uri}{sep}{query}"}

    if not payload.allow:
        return back(error="access_denied", state=payload.state)

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sign in to allow an app.")
    try:
        who = auth.verify_id_token(authorization.split("Bearer ")[1].strip())
    except Exception:
        raise HTTPException(status_code=401, detail="Sign in again to allow an app.")
    uid = who.get("uid", "")

    code = mcp_oauth.new_secret(24)
    rtdb.reference(f"mcp_oauth_codes/{mcp_oauth.hash_token(code)}").set({
        "uid": uid,
        "clientId": payload.client_id,
        "redirectUri": payload.redirect_uri,
        "challenge": payload.code_challenge,
        "expiresAt": mcp_oauth.code_expiry(),
    })
    _mcp_note_app(uid, client.get("clientName") or "An app")
    _oauth_note(payload.client_id, "allow", True, "code made")
    return back(code=code, state=payload.state)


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


@app.post("/mcp/oauth/token")
async def oauth_token(request: Request):
    raw = await _oauth_payload(request)
    _oauth_note(
        str(raw.get("client_id") or ""),
        "token",
        True,
        ("ctype=" + (request.headers.get("content-type") or "")[:30]
         + " keys=" + ",".join(sorted(raw.keys()))[:70]),
    )
    payload = OAuthTokenRequest(**{
        k: raw.get(k) for k in (
            "grant_type", "code", "client_id", "redirect_uri", "code_verifier", "refresh_token"
        ) if raw.get(k) is not None
    })
    if payload.grant_type == "refresh_token":
        entry = rtdb.reference(f"mcp_oauth_tokens/{mcp_oauth.hash_token(payload.refresh_token)}").get()
        if not isinstance(entry, dict) or not entry.get("isRefresh") or mcp_oauth.is_expired(entry.get("expiresAt")):
            raise HTTPException(status_code=400, detail="That refresh token is not valid any more.")
        return _oauth_issue(entry["uid"], entry.get("clientId", ""))

    code_ref = rtdb.reference(f"mcp_oauth_codes/{mcp_oauth.hash_token(payload.code)}")
    entry = code_ref.get()
    if not isinstance(entry, dict):
        raise HTTPException(status_code=400, detail="That code is not valid any more.")
    if mcp_oauth.is_expired(entry.get("expiresAt")):
        code_ref.delete()
        raise HTTPException(status_code=400, detail="That code has expired. Start again.")
    # The specification lets a client leave the return address out of the exchange, because it
    # already sent it when the code was made. Demanding it here is what made a real client's
    # exchange fail, and the app reported that as account linking being required.
    if payload.redirect_uri and entry.get("redirectUri") != payload.redirect_uri:
        raise HTTPException(status_code=400, detail="The return address does not match.")
    if entry.get("challenge") and not mcp_oauth.pkce_ok(payload.code_verifier, entry["challenge"]):
        _oauth_note(entry.get("clientId", ""), "token", False, "code check failed")
        raise HTTPException(status_code=400, detail="The code check failed.")
    code_ref.delete()
    return _oauth_issue(entry["uid"], entry.get("clientId", ""))


def _oauth_issue(uid: str, client_id: str):
    access = mcp_oauth.new_secret(32)
    refresh = mcp_oauth.new_secret(32)
    now_iso = datetime.now(timezone.utc).isoformat()
    rtdb.reference(f"mcp_oauth_tokens/{mcp_oauth.hash_token(access)}").set({
        "uid": uid,
        "clientId": client_id,
        "expiresAt": mcp_oauth.token_expiry(),
        "createdAt": now_iso,
    })
    # The refresh token is a token of its own, so it is looked up the same way. Without this
    # the quiet renewal answered "not valid", which is a sign in that never lasts.
    rtdb.reference(f"mcp_oauth_tokens/{mcp_oauth.hash_token(refresh)}").set({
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


@app.post("/mcp/oauth/revoke")
async def oauth_revoke(request: Request):
    raw = await _oauth_payload(request)
    token = str(raw.get("token") or "")
    if token:
        rtdb.reference(f"mcp_oauth_tokens/{mcp_oauth.hash_token(token)}").delete()
    return {"status": "revoked"}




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


@app.on_event("startup")
async def _start_connector_sweep():
    """Clean the connector records on its own, every six hours.

    A person should never have to run a command to keep this tidy, and a dead token should
    not sit in the database until someone notices it.
    """
    async def sweep():
        while True:
            try:
                cleanup_connector(dry=0, days=30, x_api_key=INTERNAL_API_SECRET)
            except Exception as error:
                print(f"[sweep] connector cleanup failed: {error}", flush=True)
            await asyncio.sleep(6 * 3600)

    if INTERNAL_API_SECRET:
        asyncio.create_task(sweep())


@app.post("/api/internal/cleanup-connector")
def cleanup_connector(dry: int = 1, days: int = 30, x_api_key: str = Header(None)):
    """One pass over the connector records, removing what can never be used again.

    Removed: expired tokens, codes that were never exchanged, tokens whose account is gone,
    and app list lines not used for `days` days. Kept: everything still in use.
    Call it with dry=1 first, which only counts, then dry=0 to delete.
    """
    if not INTERNAL_API_SECRET or not x_api_key or not secrets.compare_digest(x_api_key, INTERNAL_API_SECRET):
        raise HTTPException(status_code=403, detail="Not allowed.")

    now = datetime.now(timezone.utc)
    cutoff = now.timestamp() - days * 86400
    counts = {"expiredTokens": 0, "deadCodes": 0, "orphanTokens": 0, "idleApps": 0}
    users = rtdb.reference("users").get() or {}
    live_uids = set()
    if isinstance(users, dict):
        for profile in users.values():
            if isinstance(profile, dict):
                live_uids.add(str(profile.get("uid") or "")) if profile.get("uid") else None

    def account_alive(uid: str) -> bool:
        # A uid is an address in this product, so the users node is asked by its key.
        return bool(uid) and rtdb.reference(f"users/{rtdb_safe_key(uid)}").get() is not None

    for node, label in (("mcp_oauth_tokens", "expiredTokens"), ("mcp_oauth_codes", "deadCodes")):
        rows = rtdb.reference(node).get() or {}
        if not isinstance(rows, dict):
            continue
        for key, entry in list(rows.items()):
            if not isinstance(entry, dict):
                continue
            uid = str(entry.get("uid") or "")
            expires = entry.get("expiresAt") or entry.get("createdAt") or ""
            stale = False
            try:
                if isinstance(expires, (int, float)):
                    stale = float(expires) < now.timestamp()
                elif isinstance(expires, str) and expires:
                    stale = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() < now.timestamp()
            except Exception:
                stale = False
            if node == "mcp_oauth_codes" and not stale:
                # A code lives minutes, not days.
                try:
                    made = datetime.fromisoformat(str(entry.get("createdAt", "")).replace("Z", "+00:00"))
                    stale = made.timestamp() < now.timestamp() - 3600
                except Exception:
                    stale = False
            if not account_alive(uid):
                counts["orphanTokens" if node == "mcp_oauth_tokens" else "deadCodes"] += 1
                if not dry:
                    rtdb.reference(f"{node}/{key}").delete()
                continue
            if stale:
                counts[label] += 1
                if not dry:
                    rtdb.reference(f"{node}/{key}").delete()

    # App registrations that nothing points at any more.
    live_clients = set()
    for node in ("mcp_oauth_tokens", "mcp_oauth_codes"):
        rows = rtdb.reference(node).get() or {}
        if isinstance(rows, dict):
            for entry in rows.values():
                if isinstance(entry, dict):
                    cid = str(entry.get("clientId") or entry.get("client_id") or "")
                    if cid:
                        live_clients.add(cid)
    counts["idleClients"] = 0
    clients = rtdb.reference("mcp_oauth_clients").get() or {}
    if isinstance(clients, dict):
        for client_id, client in list(clients.items()):
            if client_id in live_clients:
                continue
            made = str((client or {}).get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                age = days * 86400
            if age < 86400:
                continue  # a fresh registration may still be in the middle of signing in
            counts["idleClients"] += 1
            if not dry:
                rtdb.reference(f"mcp_oauth_clients/{client_id}").delete()

    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        apps = profile.get("mcp", {}).get("apps") if isinstance(profile.get("mcp"), dict) else None
        if not isinstance(apps, dict):
            continue
        for app_key, app in list(apps.items()):
            if not isinstance(app, dict):
                continue
            last = str(app.get("lastUsedAt") or "")
            try:
                used = datetime.fromisoformat(last.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if used < cutoff:
                counts["idleApps"] += 1
                if not dry:
                    rtdb.reference(f"users/{key}/mcp/apps/{app_key}").delete()

    # The sign in log: keep a week, drop the rest, or it grows with every connection.
    counts["logEntries"] = 0
    keep_after = (now - timedelta(days=7)).isoformat()
    recent = rtdb.reference("mcp_oauth_log/_recent").get() or {}
    if isinstance(recent, dict):
        for key, entry in list(recent.items()):
            at = str((entry or {}).get("at") or "") if isinstance(entry, dict) else ""
            if at and at < keep_after:
                counts["logEntries"] += 1
                if not dry:
                    rtdb.reference(f"mcp_oauth_log/_recent/{key}").delete()
    by_client = rtdb.reference("mcp_oauth_log/by_client").get() or {}
    if isinstance(by_client, dict):
        for client_id, entry in list(by_client.items()):
            at = str((entry or {}).get("at") or "") if isinstance(entry, dict) else ""
            if at and at < keep_after:
                counts["logEntries"] += 1
                if not dry:
                    rtdb.reference(f"mcp_oauth_log/by_client/{client_id}").delete()

    # A domain claimed but never verified is released, so the real owner can have it.
    counts["releasedDomains"] = 0
    claimed = rtdb.reference("domains").get() or {}
    if isinstance(claimed, dict):
        for key, entry in list(claimed.items()):
            if not isinstance(entry, dict):
                continue
            owner_uid = str(entry.get("ownerUid") or "")
            if not owner_uid:
                continue
            saved = rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").get() or {}
            if isinstance(saved, dict) and saved.get("verified"):
                continue
            made = str((saved or {}).get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 3600:
                continue
            counts["releasedDomains"] += 1
            if not dry:
                rtdb.reference(f"domains/{key}").delete()
                rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").delete()

    # A mailbox whose login was removed in the console: finish the job.
    counts["orphanMailboxes"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        uid = str(profile.get("uid") or profile.get("email") or key.replace(",", "."))
        try:
            auth.get_user(uid)
        except auth.UserNotFoundError:
            counts["orphanMailboxes"] += 1
            _purge_orphan_mailbox(key, profile, bool(dry))
        except Exception:
            continue

    # A personal profile keeps no kind and no plan any more. Old ones are trimmed here, so
    # nobody has to run a script.
    counts["trimmedProfiles"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        if str(profile.get("accountType") or "personal").lower() == "business":
            continue
        spare = [f for f in ("accountType", "plan") if f in profile]
        if not spare:
            continue
        counts["trimmedProfiles"] += 1
        if not dry:
            for field in spare:
                rtdb.reference(f"users/{key}/{field}").delete()

    # A last call line was written for support and read by nobody. Old ones go.
    counts["lastCallLines"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        if rtdb.reference(f"users/{key}/mcp/lastCall").get() is not None:
            counts["lastCallLines"] += 1
            if not dry:
                rtdb.reference(f"users/{key}/mcp/lastCall").delete()

    # A signup that was never finished leaves a pending node with a code in it, for ever.
    counts["abandonedSignups"] = 0
    pending = rtdb.reference("pending").get() or {}
    if isinstance(pending, dict):
        for key, entry in list(pending.items()):
            made = str((entry or {}).get("createdAt") or "") if isinstance(entry, dict) else ""
            if not made:
                continue
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 86400:
                continue
            counts["abandonedSignups"] += 1
            if not dry:
                rtdb.reference(f"pending/{key}").delete()

    # A payment that was never completed is not a record worth keeping after a month.
    counts["staleOrders"] = 0
    orders = rtdb.reference("billing_orders").get() or {}
    if isinstance(orders, dict):
        for order_id, order in list(orders.items()):
            if not isinstance(order, dict):
                continue
            status = str(order.get("status") or "").lower()
            if status in ("paid", "active"):
                continue
            made = str(order.get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 30 * 86400:
                continue
            counts["staleOrders"] += 1
            if not dry:
                rtdb.reference(f"billing_orders/{order_id}").delete()

    return {"dryRun": bool(dry), "days": days, "removed": counts}


# ==============================================================================
# 11. CONTACTS (a name and an address, kept on the account)
# ==============================================================================
class ContactRequest(BaseModel):
    email: str = ""
    name: str = ""


def _contact_key(email: str) -> str:
    return hashlib.sha1(email.strip().lower().encode()).hexdigest()[:20]


@app.get("/api/contacts")
def contacts_list(user=Depends(verify_firebase_user)):
    """Every address this account has saved, newest name first."""
    uid = user["uid"]
    stored = rtdb.reference(f"users/{user_node(uid)}/contacts").get() or {}
    rows = []
    for key, item in (stored.items() if isinstance(stored, dict) else []):
        if isinstance(item, dict) and item.get("email"):
            rows.append({"email": item.get("email"), "name": item.get("name", "")})
    rows.sort(key=lambda r: str(r["name"] or r["email"]).lower())
    return {"contacts": rows}


@app.post("/api/contacts")
def contacts_save(payload: ContactRequest, user=Depends(verify_firebase_user)):
    """Remember one address. Sending to it again only updates the name."""
    uid = user["uid"]
    email = str(payload.email or "").strip().lower()
    if "@" not in email or len(email) > 254:
        raise HTTPException(status_code=400, detail="That is not a complete address.")
    name = str(payload.name or "").strip()[:80] or email.split("@")[0].replace(".", " ").replace("_", " ")
    rtdb.reference(f"users/{user_node(uid)}/contacts/{_contact_key(email)}").update({
        "email": email,
        "name": name,
        "savedAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "saved", "email": email, "name": name}


# ==============================================================================
# 10. BILLING (a plan is granted from the provider's word, never from the page)
# ==============================================================================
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


@app.get("/api/messages")
def list_messages(folder: str = "inbox", limit_count: int = 50, user=Depends(verify_firebase_user)):
    """The mailbox, read on the server, for the caller only.

    The app reads its own mail straight from Firestore. When that read is refused (a rule
    not published yet, a browser that cannot reach it), the page falls back to this, so a
    mailbox still opens. Nothing here can reach anyone else's mail: the uid comes from the
    token, never from the request.
    """
    uid = user["uid"]
    wanted = (folder or "inbox").strip().lower()
    if wanted not in ("inbox", "sent", "drafts", "spam", "trash", "starred", "all"):
        wanted = "inbox"
    take = max(1, min(int(limit_count or 50), 200))

    rows = []
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        query = coll.where("folder", "==", wanted) if wanted != "all" else coll
        for doc in query.stream():
            data = doc.to_dict() or {}
            if wanted == "starred" and not data.get("starred"):
                continue
            data["id"] = doc.id
            rows.append(data)
    except Exception as error:
        print(f"[messages] read failed for {uid}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The mailbox could not be read just now.")

    rows.sort(key=lambda m: str(m.get("createdAt") or ""), reverse=True)
    return {"folder": wanted, "total": len(rows), "messages": rows[:take]}


@app.get("/api/billing/status")
def billing_status(user=Depends(verify_firebase_user)):
    uid = user["uid"]
    profile = read_profile(uid)
    last = rtdb.reference(f"users/{user_node(uid)}/billing/last").get() or {}
    return {
        "plan": profile.get("plan", "free"),
        "planEndsAt": profile.get("planEndsAt", ""),
        "configured": billing.configured(),
        "last": last,
        "prices": billing.PLAN_PRICES,
    }


@app.post("/api/billing/order")
def billing_create_order(payload: BillingOrderRequest, user=Depends(verify_firebase_user)):
    """Start a payment. The page gets a session, and the plan waits for the webhook."""
    uid = user["uid"]
    plan = str(payload.plan or "").lower()
    if plan not in billing.PLAN_PRICES:
        raise HTTPException(status_code=400, detail="That plan is not on sale.")
    # Extra space is sold by the gigabyte, so the person says how many and the amount follows.
    quantity = int(getattr(payload, "quantity", 0) or 0)
    term = str(getattr(payload, "term", "monthly") or "monthly").strip().lower()
    if plan == "extra":
        if quantity < 1 or quantity > 50:
            raise HTTPException(status_code=400, detail="Say how many gigabytes, between 1 and 50.")
        months = 1
        amount = billing.PLAN_PRICES["extra"] * quantity
    else:
        quantity = 1
        if term not in billing.TERMS:
            raise HTTPException(status_code=400, detail="Say monthly, six or yearly.")
        months = billing.TERMS[term]
        # A longer term is the monthly price for every month of it, so the total is honest
        # and nobody has to guess what a discount would have been.
        amount = billing.PLAN_PRICES[plan] * months
    if not billing.configured():
        raise HTTPException(status_code=503, detail="Payments are not switched on yet.")

    profile = read_profile(uid)
    order_id = billing.safe_id(f"eym_{plan}_{uid}_{int(time.time())}", 45)
    try:
        order = billing.create_order(
            order_id=order_id,
            amount=amount,
            customer_id=uid,
            email=str(profile.get("email") or ""),
            phone=str(profile.get("mobile") or ""),
            return_url=f"{CONNECTOR_BASE_URL}/api/billing/done?order={order_id}",
        )
    except Exception as exc:
        print(f"[billing] order failed for {uid}: {exc}", flush=True)
        raise HTTPException(
            status_code=502,
            detail=f"The payment could not be started. {str(exc)[:180]}",
        )

    rtdb.reference(f"billing_orders/{order_id}").set({
        "uid": uid,
        "plan": plan,
        "term": term,
        "months": months,
        "quantity": quantity,
        "amount": amount,
        "createdAt": datetime.now(timezone.utc).isoformat(),
        "status": "created",
    })
    return {
        "orderId": order_id,
        "amount": amount,
        "quantity": quantity,
        "months": months,
        "sessionId": order.get("payment_session_id", ""),
        "env": billing.ENV,
    }


@app.get("/api/billing/done")
def billing_done(order: str = ""):
    """Where the provider sends the person back. It says nothing about the money.

    It also does not leave them on a dead page: they are taken to the panel, which asks the
    server whether the plan is on yet. The money is still confirmed by the webhook alone.
    """
    target = f"{CONNECTOR_BASE_URL}/business/admin/payments/"
    return Response(
        content=(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />"
            "<meta name=\"robots\" content=\"noindex\" /><title>Payment received — Eyemail</title>"
            "<style>body{margin:0;background:#eef1f4;color:#101a2b;font:15px/1.6 system-ui,sans-serif;"
            "display:flex;align-items:center;justify-content:center;min-height:100vh}"
            ".b{background:#fff;border:1px solid #e2e8ee;border-radius:16px;padding:28px 30px;max-width:420px;text-align:center}"
            "a{display:inline-block;margin-top:14px;background:#1857b8;color:#fff;text-decoration:none;"
            "padding:11px 18px;border-radius:10px;font-weight:600}</style></head><body><div class=\"b\">"
            "<h1 style=\"font-size:20px;margin:0 0 6px\">Payment received</h1>"
            "<p style=\"margin:0;color:#4a5a6a\">The plan is switched on the moment the provider confirms it, "
            "which usually takes a few seconds.</p>"
            f"<a href=\"{target}\">Back to the panel</a></div>"
            f"<script>setTimeout(function(){{location.replace(\"{target}\");}}, 2500);</script>"
            "</body></html>"
        ),
        media_type="text/html",
    )


@app.post("/webhook/cashfree")
async def cashfree_webhook(request: Request):
    """The only place a plan is granted. A body without our signature is ignored."""
    raw = await request.body()
    stamp = request.headers.get("x-webhook-timestamp") or ""
    sig = request.headers.get("x-webhook-signature") or ""
    if not billing.signature_ok(raw, stamp, sig):
        raise HTTPException(status_code=403, detail="That webhook is not signed by the provider.")

    try:
        body = _json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        raise HTTPException(status_code=400, detail="Webhook body must be JSON.")

    info = billing.order_of(body)
    order_id = info["orderId"]
    stored = rtdb.reference(f"billing_orders/{order_id}").get()
    if not isinstance(stored, dict):
        return {"status": "unknown order"}

    uid = str(stored.get("uid") or "")
    plan = str(stored.get("plan") or "")
    paid = info["status"].upper() in ("SUCCESS", "PAID") or "SUCCESS" in info["type"].upper()

    if not paid:
        rtdb.reference(f"billing_orders/{order_id}").update({"status": "not paid", "seen": info})
        return {"status": "not paid"}

    # A webhook can arrive twice; the second one must not extend the plan again.
    if stored.get("status") == "paid":
        return {"status": "already granted"}

    now = datetime.now(timezone.utc)
    months = int(stored.get("months", 1) or 1)
    ends = (now + timedelta(days=billing.PLAN_DAYS * months)).isoformat()
    current = read_profile(uid)

    if plan == "extra":
        # Space only. The plan and the day it ends are left exactly as they were.
        quantity = int(stored.get("quantity", 1) or 1)
        added = quantity * 1024 * 1024 * 1024
        if current:
            current["extraBytes"] = int(current.get("extraBytes", 0) or 0) + added
            current["storageLimitBytes"] = int(current.get("storageLimitBytes", 0) or 0) + added
            write_profile(uid, current)
        company_extra = str((current or {}).get("orgDomain") or "")
        if company_extra:
            _org_ref(company_extra, "storage/limitBytes").transaction(
                lambda now_limit: int(now_limit or 0) + added
            )
        rtdb.reference(f"billing_orders/{order_id}").update({
            "status": "paid", "paidAt": now.isoformat(), "granted": f"{quantity} GB added",
        })
        return {"status": "granted", "plan": "extra", "quantity": quantity}
    if current:
        current["plan"] = plan
        current["planEndsAt"] = ends
        if str(current.get("accountType") or "").lower() == "business":
            write_profile(uid, current)
        else:
            write_profile(uid, current)
    else:
        rtdb.reference(f"users/{user_node(uid)}").update({"plan": plan, "planEndsAt": ends})
    # The company's own record says which plan it is on, so the pool size follows the money.
    company = str((current or {}).get("orgDomain") or "")
    if company:
        _org_ref(company, "plan").set(plan)
        _org_ref(company, "storage/limitBytes").set(plan_storage_bytes(plan))
    rtdb.reference(f"billing_orders/{order_id}").update({
        "status": "paid",
        "paidAt": now.isoformat(),
        "reference": info["reference"],
    })
    rtdb.reference(f"users/{user_node(uid)}/billing/last").set({
        "plan": plan,
        "amount": stored.get("amount"),
        "at": now.isoformat(),
        "orderId": order_id,
    })
    return {"status": "granted", "plan": plan}


# ==============================================================================
# 9. MCP SERVER (an assistant reads and prepares mail, with the person's token)
# ==============================================================================
# The tools live in mcp/tools/, one file each, and the protocol in mcp/server.py. This
# section is the only glue: a token, the reads, and the two addresses.

from mcp import deps as mcp_deps
from mcp import server as mcp_server
from mcp.auth import Caller, new_token, token_key


def _mcp_mails(uid: str, folder: str, limit: int):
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
    hits = []
    for data in _mcp_recent(uid):
        blob = " ".join(str(data.get(k, "")) for k in ("subject", "body", "from", "fromName", "to")).lower()
        if query in blob:
            hits.append(data)
    return hits[:limit]


def _mcp_mail(uid: str, mail_id: str):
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
    profile = read_profile(uid)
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


def _mcp_send_now(uid: str, to: str, subject: str, body: str) -> bool:
    """Send it the way the mailbox would, and keep a copy in Sent."""
    profile = read_profile(uid)
    sender_email = str(profile.get("email", "")).lower()
    sender_name = profile.get("name", sender_email.split("@")[0])
    used, _limit, full = storage_state(profile)
    if full:
        return False
    body = _clean_outgoing(body)
    try:
        send_via_brevo(sender_name, sender_email, to, subject, body)
    except Exception as exc:
        print(f"[mcp] send failed for {sender_email}: {exc}", flush=True)
        return False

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
    rtdb.reference(f"users/{user_node(uid)}").update({"storageUsedBytes": used + size})
    company = str((read_profile(uid) or {}).get("orgDomain") or "")
    if company:
        _org_add_used(company, uid, size)
    return True


def _mcp_draft(uid: str, to: str, subject: str, body: str):
    """Keep the mail as a draft, and put it in the queue that waits for a person."""
    profile = read_profile(uid)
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
    profile = read_profile(uid)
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
    ref = rtdb.reference(f"users/{user_node(uid)}/mcp/usage/{today}")

    class _Over(Exception):
        pass

    def bump(current):
        used = int((current or {}).get("calls", 0) or 0) if isinstance(current, dict) else 0
        if used >= MCP_DAILY_CALLS:
            raise _Over()
        return {"calls": used + 1}

    try:
        ref.transaction(bump)
        return True
    except _Over:
        return False
    except Exception:
        # A counter that cannot be written must not stop the feature.
        return True


def _mcp_remember(uid: str, info: dict):
    """Keep the last call, so "it still fails" can be answered with facts."""
    try:
        rtdb.reference(f"users/{user_node(uid)}/mcp/lastCall").set(info)
    except Exception:
        pass


def _mcp_uid_for(token: str):
    if not token or not token.startswith("eym_"):
        return None
    entry = rtdb.reference(f"mcp_tokens/{token_key(token)}").get()
    if not isinstance(entry, dict):
        return None
    return str(entry.get("uid") or "") or None


def _mcp_note_app(uid: str, client_name: str):
    """Remember which app used the address, by the name it gives.

    The person never types a name: the app says who it is when it connects, and that is what
    the list on screen shows. It never refuses a call: a name is a label, not a permission.
    """
    name = (client_name or "").strip()[:40]
    if not name or name.lower() in ("mcp", "unknown", "unknown app", "test"):
        return ""
    key = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or ""
    node = f"users/{user_node(uid)}/mcp"
    try:
        # A name is never a reason to refuse a connection, but a revoked one is not written
        # back into the list, or Revoke would undo itself on the app's next call.
        if rtdb.reference(f"{node}/blocked/{key}").get():
            return key
        app_ref = rtdb.reference(f"{node}/apps/{key}")
        current = app_ref.get() or {}
        now_iso = datetime.now(timezone.utc).isoformat()
        app_ref.update({
            "name": name,
            "firstSeen": current.get("firstSeen") or now_iso,
            "lastUsedAt": now_iso,
            "uses": int(current.get("uses", 0) or 0) + 1,
        })
    except Exception as exc:
        print(f"[mcp] could not note the app: {exc}", flush=True)
    return key


@app.post("/mcp")
@app.post("/mcp/{token}")
async def mcp_endpoint(request: Request, token: str = ""):
    """The connector address. One address per person, in the path."""
    if not token:
        header = request.headers.get("authorization") or ""
        token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    uid = _mcp_uid_for(token)
    if not uid:
        # The second way in: a token from the sign in. An unknown one still answers with the
        # same sentence as before, so nothing about the address road changes.
        uid = _oauth_uid_for(token)
    if not uid:
        # A refusal is recorded against nothing, because there is no account to record it
        # against. That is itself the answer: the address is not one of ours any more.
        return JSONResponse(
            status_code=401,
            content={"error": ("This connector address is not valid any more. Open Eyemail, "
                               "Settings, Connections, and copy the address shown there.")},
        )

    # The last call used to be kept here for support. Nobody read it, so it is not written.

    if not _mcp_take_call(uid):
        return JSONResponse(
            status_code=429,
            content={"error": (f"This connection has used its {MCP_DAILY_CALLS} calls for today. "
                               "It works again after midnight UTC.")},
        )

    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "JSON-RPC body expected."})


    batched = isinstance(payload, list)
    first = payload[0] if batched and payload else payload
    client_name = ""
    if isinstance(first, dict) and first.get("method") == "initialize":
        info = (first.get("params") or {}).get("clientInfo") or {}
        client_name = str(info.get("name") or "") if isinstance(info, dict) else ""
    # Only a real refusal stops the call; an app with no name is simply not listed.
    _mcp_note_app(uid, client_name)

    profile = read_profile(uid)
    caller = Caller(uid, profile.get("email", ""), _MCP_READS)
    if batched:
        answers = []
        for one in payload:
            got = await mcp_server.handle(one, caller)
            if got is not None:
                answers.append(got)
        if not answers:
            return Response(status_code=202)
        accept = (request.headers.get("accept") or "").lower()
        if "text/event-stream" in accept and "application/json" not in accept:
            body = "".join(f"event: message\ndata: {_json.dumps(a)}\n\n" for a in answers)
            return Response(content=body, media_type="text/event-stream",
                            headers={"Cache-Control": "no-cache"})
        return JSONResponse(content=answers)

    answer = await mcp_server.handle(payload, caller)
    try:
        last = rtdb.reference(f"users/{user_node(uid)}/mcp/lastCall").get() or {}
        last.update({
            "method": str((first or {}).get("method") or ""),
            "client": str(((first or {}).get("params") or {}).get("clientInfo", {}).get("name") or "")
            if isinstance(first, dict) else "",
            "answered": "none" if answer is None else "ok",
            "error": "" if answer is None or "error" not in (answer or {}) else str(answer["error"])[:120],
        })
        rtdb.reference(f"users/{user_node(uid)}/mcp/lastCall").set(last)
    except Exception:
        pass
    if answer is None:
        return Response(status_code=202)

    # A client that asks for a stream gets a stream. One short event is a valid stream, and
    # it is what a connector that only speaks SSE will accept.
    accept = (request.headers.get("accept") or "").lower()
    if "text/event-stream" in accept and "application/json" not in accept:
        body = f"event: message\ndata: {_json.dumps(answer)}\n\n"
        return Response(content=body, media_type="text/event-stream",
                        headers={"Cache-Control": "no-cache"})
    return JSONResponse(content=answer)


@app.get("/mcp/{token}/debug")
async def mcp_debug(token: str):
    """The last call on this address, so a failing connector can be diagnosed in words."""
    uid = _mcp_uid_for(token)
    if not uid:
        return JSONResponse(status_code=401, content={
            "addressLive": False,
            "hint": "This address is not one of ours any more. Copy the one in Settings, Connections.",
        })
    last = rtdb.reference(f"users/{user_node(uid)}/mcp/lastCall").get() or {}
    # Which mailbox this address reads, and what it can see. Enough to compare with what the
    # app shows, without printing the whole account id.
    seen = {}
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        for doc in coll.limit(500).stream():
            folder = str((doc.to_dict() or {}).get("folder") or "?")
            seen[folder] = seen.get(folder, 0) + 1
    except Exception as exc:
        seen = {"error": str(exc)[:80]}
    return {
        "addressLive": True,
        "lastCall": last,
        "mailbox": {"uidTail": uid[-4:], "visible": seen},
    }


@app.get("/api/mcp/health")
def mcp_health(user=Depends(verify_firebase_user)):
    """Is the address live, and what does it offer. For when a platform says "denied"."""
    uid = user["uid"]
    stored = own_ref(uid, "mcp/link").get() or {}
    token = str(stored.get("value") or "")
    live = bool(token) and _mcp_uid_for(token) == uid
    return {
        "addressSet": bool(token),
        "addressLive": live,
        "tools": [t["name"] for t in mcp_server.describe()],
        "hint": "" if live else "Make a new address: the old one was regenerated or revoked.",
    }


@app.options("/mcp/{token}")
async def mcp_preflight(token: str):
    """A browser based client asks first; answer it, or it never sends the real call."""
    return Response(status_code=204, headers={
        "Allow": "POST, OPTIONS",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "content-type, authorization, mcp-protocol-version, mcp-session-id",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
    })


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


@app.get("/mcp")
async def mcp_root(request: Request):
    """Opening the base address in a browser used to answer a bare error."""
    if _wants_a_page(request):
        return Response(content=MCP_BROWSER_PAGE, media_type="text/html")
    return JSONResponse(status_code=405, content={"error": "Use POST with a connector address."})


@app.get("/mcp/{token}")
async def mcp_probe(token: str, request: Request):
    """No server initiated stream here, and saying so is what the protocol expects.

    It used to answer with JSON. A client that opens this to listen then received a body
    that is not a stream, and the connection went nowhere. 405 is the honest answer, and
    the header tells the client what it may do instead. A browser gets a page instead,
    because a person who pastes the address there should not see a bare error.
    """
    if _wants_a_page(request):
        return Response(content=MCP_BROWSER_PAGE, media_type="text/html")

    uid = _mcp_uid_for(token) or _oauth_uid_for(token)
    if not uid:
        return JSONResponse(status_code=401, content={"error": "A valid connector token is required."})
    return Response(status_code=405, headers={"Allow": "POST"})


@app.get("/api/mcp/link")
def mcp_link(user=Depends(verify_firebase_user)):
    """The one address this person gives to apps, and who has used it."""
    uid = user["uid"]
    stored = own_ref(uid, "mcp/link").get() or {}
    apps = own_ref(uid, "mcp/apps").get() or {}
    blocked = own_ref(uid, "mcp/blocked").get() or {}

    listed = []
    if isinstance(apps, dict):
        for key, app in apps.items():
            if not isinstance(app, dict):
                continue
            listed.append({
                "key": key,
                "name": app.get("name", "Unknown app"),
                "firstSeen": app.get("firstSeen", ""),
                "lastUsedAt": app.get("lastUsedAt", ""),
                "uses": int(app.get("uses", 0) or 0),
            })
    listed.sort(key=lambda a: a.get("lastUsedAt", ""), reverse=True)

    return {
        "address": f"{CONNECTOR_BASE_URL}/mcp/{stored['value']}" if stored.get("value") else "",
        "createdAt": stored.get("createdAt", ""),
        "apps": listed,
        "blocked": list(blocked.keys()) if isinstance(blocked, dict) else [],
        "tools": [t["name"] for t in mcp_server.describe()],
    }


def _mcp_oauth_purge(uid: str, client_id: str = "") -> dict:
    """Delete the sign in records that belong to this account.

    Regenerating the address, or stopping an app, used to leave its codes and tokens behind,
    so the connector nodes filled with entries that could never be used again. A dead token
    in the database is not harmless: it is a key nobody is watching.
    """
    removed = {"codes": 0, "tokens": 0}
    for node, key in (("mcp_oauth_codes", "codes"), ("mcp_oauth_tokens", "tokens")):
        try:
            rows = rtdb.reference(node).get() or {}
            if not isinstance(rows, dict):
                continue
            for entry_key, entry in list(rows.items()):
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("uid") or "") != uid:
                    continue
                entry_client = str(entry.get("client_id") or entry.get("clientId") or "")
                if client_id and entry_client != client_id:
                    continue
                rtdb.reference(f"{node}/{entry_key}").delete()
                removed[key] += 1
        except Exception as error:
            print(f"[oauth] purge failed node={node} uid={uid} {error}", flush=True)
    return removed


@app.post("/api/mcp/link")
def mcp_make_link(user=Depends(verify_firebase_user)):
    """Make the address, or regenerate it.

    Regenerating is the big switch: a new address, and every app that was using the old one
    is cut off at once, because the old address stops existing.
    """
    uid = user["uid"]
    node = f"users/{user_node(uid)}/mcp"
    old = rtdb.reference(f"{node}/link").get() or {}
    if old.get("value"):
        try:
            rtdb.reference(f"mcp_tokens/{token_key(old['value'])}").delete()
        except Exception:
            pass

    token = new_token()
    now_iso = datetime.now(timezone.utc).isoformat()
    rtdb.reference(f"mcp_tokens/{token_key(token)}").set({"uid": uid})
    rtdb.reference(f"{node}/link").set({"value": token, "createdAt": now_iso})
    # A new address means a clean list: the old apps can no longer reach anything.
    rtdb.reference(f"{node}/apps").delete()
    rtdb.reference(f"{node}/blocked").delete()
    purged = _mcp_oauth_purge(uid)
    return {
        "address": f"{CONNECTOR_BASE_URL}/mcp/{token}",
        "createdAt": now_iso,
        "cleared": purged,
    }


@app.post("/api/mcp/apps/{app_key}/revoke")
def mcp_block_app(app_key: str, user=Depends(verify_firebase_user)):
    """Stop one app, without touching the others.

    With one address per person, this is a block by the name the app announces itself with.
    Said plainly: a different app could announce the same name, and the same app could
    announce a different one, so this is a lock on a door, not a wall. Regenerating the
    address is the wall.
    """
    uid = user["uid"]
    node = f"users/{user_node(uid)}/mcp"
    apps = rtdb.reference(f"{node}/apps").get() or {}
    app = apps.get(app_key) if isinstance(apps, dict) else None
    if not isinstance(app, dict):
        raise HTTPException(status_code=404, detail="That app has not used this address.")
    client_id = str(app.get("clientId") or "")
    rtdb.reference(f"{node}/apps/{app_key}").delete()
    if client_id:
        _mcp_oauth_purge(uid, client_id)
    # The app still works, because a name is not a permission. The note only stops the name
    # from coming back into the list, which is what Revoke is for.
    rtdb.reference(f"{node}/blocked/{app_key}").set({
        "name": app.get("name", ""),
        "revokedAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "revoked", "name": app.get("name", "")}


@app.post("/api/mcp/apps/{app_key}/allow")
def mcp_allow_app(app_key: str, user=Depends(verify_firebase_user)):
    """Let that app in again, for when it was blocked by mistake."""
    uid = user["uid"]
    node = f"users/{user_node(uid)}/mcp"
    blocked = rtdb.reference(f"{node}/blocked/{app_key}").get() or {}
    rtdb.reference(f"{node}/blocked/{app_key}").delete()
    # Back in the list as blocked-free, with the name it had, so the person sees what they allowed.
    if isinstance(blocked, dict) and blocked.get("name"):
        rtdb.reference(f"{node}/apps/{app_key}").update({
            "name": blocked.get("name"),
            "firstSeen": datetime.now(timezone.utc).isoformat(),
            "lastUsedAt": "",
            "uses": 0,
        })
    return {"status": "allowed"}



