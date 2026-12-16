"""The sign in a public listing needs.

A remote server with authentication is read through two discovery documents, and then the
usual exchange: register, authorize, token, refresh, revoke. This file holds the parts that
do not need the app: hashing, lifetimes, and the shapes the documents answer with.

Nothing here touches the address path. An app connected by address keeps working exactly as
it did, and this is only the second way in.
"""

import hashlib
import secrets
import time

CODE_LIFE_SECONDS = 120
TOKEN_LIFE_SECONDS = 30 * 24 * 60 * 60  # thirty days, then a quiet refresh
SCOPE = "mail"

PROTECTED_RESOURCE = {
    "resource": "",           # filled with the service address when it is answered
    "authorization_servers": [],
    "scopes_supported": [SCOPE],
    "bearer_methods_supported": ["header"],
}

AUTHORIZATION_SERVER = {
    "issuer": "",             # filled with the service address when it is answered
    "authorization_endpoint": "",
    "token_endpoint": "",
    "registration_endpoint": "",
    "revocation_endpoint": "",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "code_challenge_methods_supported": ["S256"],
    "token_endpoint_auth_methods_supported": ["none"],
    "scopes_supported": [SCOPE],
}


def hash_token(value: str) -> str:
    """Only the hash is ever stored, the same rule the address already follows."""
    return hashlib.sha256((value or "").encode()).hexdigest()


def new_secret(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def new_client_id() -> str:
    return "eyc_" + secrets.token_hex(8)


def code_expiry() -> int:
    return int(time.time()) + CODE_LIFE_SECONDS


def token_expiry() -> int:
    return int(time.time()) + TOKEN_LIFE_SECONDS


def is_expired(stamp) -> bool:
    try:
        return int(stamp or 0) < int(time.time())
    except Exception:
        return True


def documents(base: str) -> tuple:
    """The two discovery documents, for one base address."""
    base = (base or "").rstrip("/")
    resource = dict(PROTECTED_RESOURCE)
    resource["resource"] = f"{base}/mcp"
    resource["authorization_servers"] = [base]

    server = dict(AUTHORIZATION_SERVER)
    server["issuer"] = base
    server["authorization_endpoint"] = f"{base}/mcp/oauth/authorize"
    server["token_endpoint"] = f"{base}/mcp/oauth/token"
    server["registration_endpoint"] = f"{base}/mcp/oauth/register"
    server["revocation_endpoint"] = f"{base}/mcp/oauth/revoke"
    return resource, server


def pkce_ok(verifier: str, challenge: str) -> bool:
    """S256: the challenge is the url safe hash of the verifier."""
    if not verifier or not challenge:
        return False
    digest = hashlib.sha256(verifier.encode()).digest()
    import base64
    expect = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return secrets.compare_digest(expect, challenge)
