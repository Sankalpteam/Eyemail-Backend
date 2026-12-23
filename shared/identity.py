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


def _call(method: str, path: str, kind: str, body=None):
    """One call, one answer. None when the bridge is off or the answer is not a success."""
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
        print(f"[identity] {method} {path} answered {res.status_code}", flush=True)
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
