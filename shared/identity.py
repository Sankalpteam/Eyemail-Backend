"""The bridge to Indo Account, the one place that holds who a person is.

Every call goes server to server: our backend asks, their Lambda answers. When
INDO_ACCOUNT_URL is empty the bridge is switched off and the old local records are used,
so nothing breaks before their side is live.
"""

import os

import requests

INDO_ACCOUNT_URL = os.environ.get("INDO_ACCOUNT_URL", "").strip().rstrip("/")
INDO_INTERNAL_KEY = os.environ.get("INDO_INTERNAL_KEY", "").strip() or os.environ.get(
    "INTERNAL_API_SECRET", ""
).strip()
INDO_TIMEOUT = 6


def enabled() -> bool:
    return bool(INDO_ACCOUNT_URL and INDO_INTERNAL_KEY)


def _call(method: str, path: str, kind: str, body=None, raw: bool = False):
    """One call, one answer. None when the bridge is off or the answer is not a success.

    With raw=True the whole answer comes back as (status, body) even when it failed, which is
    what a diagnosis needs.
    """
    if not enabled():
        return None
    headers = {
        "X-Internal-Key": INDO_INTERNAL_KEY,
        "X-Account-Kind": kind or "personal",
        "Content-Type": "application/json",
    }
    try:
        res = requests.request(
            method,
            f"{INDO_ACCOUNT_URL}{path}",
            headers=headers,
            json=body,
            timeout=INDO_TIMEOUT,
        )
    except Exception as error:
        print(f"[identity] {method} {path} failed: {error}", flush=True)
        return None
    if res.status_code >= 400:
        print(f"[identity] {method} {path} answered {res.status_code}: {res.text[:200]}", flush=True)
        if raw:
            return {"status": res.status_code, "body": res.text[:300]}
        return None
    try:
        return res.json()
    except Exception:
        return None


def profile(address: str, kind: str = "personal"):
    """Who this address belongs to, or None if their side does not know it."""
    return _call("GET", f"/api/v1/internal/profile/{address}", kind)


def app_item(address: str, kind: str = "personal"):
    """The Eyemail app item: plan, quota, storage, connector. Never mail."""
    answer = _call("GET", f"/api/v1/internal/apps/eyemail/{address}", kind)
    return answer.get("app") if isinstance(answer, dict) else None


def update_app(address: str, fields: dict, kind: str = "personal"):
    """Write the fields we own. Their side drops anything it does not recognise."""
    return _call("PATCH", f"/api/v1/internal/apps/eyemail/{address}", kind, fields)


def revoke_sessions(address: str, kind: str = "personal", every: bool = False):
    tail = "/sessions/all" if every else "/sessions"
    return _call("DELETE", f"/api/v1/internal/apps/eyemail/{address}{tail}", kind)

INDO_CLIENT_ID = os.environ.get("INDO_CLIENT_ID", "EYEMAIL").strip()
INDO_SCOPE = os.environ.get("INDO_SCOPE", "profile email").strip()


def exchange_code(code: str):
    """Trade the one-time code from their sign in for a token.

    The code is single use and lives a minute, so this is called once, from our server, and
    never from the browser.
    """
    return _call(
        "POST",
        "/api/v1/internal/token",
        "personal",
        {"code": code, "client_id": INDO_CLIENT_ID, "scope": INDO_SCOPE},
        raw=True,
    )


def token_still_good(token: str, with_status: bool = False):
    """Ask whether a token we hold is still valid, and who it belongs to."""
    if not enabled():
        return (0, None) if with_status else None
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Internal-Key": INDO_INTERNAL_KEY,
        "X-Account-Kind": "personal",
    }
    try:
        res = requests.get(f"{INDO_ACCOUNT_URL}/api/v1/internal/token", headers=headers, timeout=INDO_TIMEOUT)
    except Exception as error:
        print(f"[identity] token check failed: {error}", flush=True)
        return None
    if res.status_code != 200:
        return (res.status_code, None) if with_status else None
    try:
        body = res.json()
    except Exception:
        body = None
    return (res.status_code, body) if with_status else body

def refresh_access(refresh_token: str):
    """Trade a refresh token for a new access token and a new refresh token.

    Their refresh token is rotated: the one we send dies, so the new one has to be kept.
    """
    return _call(
        "POST",
        "/api/v1/internal/token/refresh",
        "personal",
        {"refresh_token": refresh_token, "client_id": INDO_CLIENT_ID},
        raw=True,
    )
