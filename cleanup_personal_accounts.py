"""One pass over every account, to make the personal shape the only shape a personal
mailbox has.

What it does, and nothing else:
  - an account with no accountType is marked personal
  - a personal account loses its domains node, because a personal mailbox has no domain
  - a personal account that was left on plan "pending" is put back on the free plan
  - every personal address is written into the one address index

It prints what it changed and never prints mail.
"""
import os
import sys
from datetime import datetime, timezone

import firebase_admin
from firebase_admin import credentials, db

raw = os.environ.get("FIREBASE_SERVICE_ACCOUNT_JSON", "")
url = os.environ.get("FIREBASE_DATABASE_URL", "")
if not raw or not url:
    sys.exit("FIREBASE_SERVICE_ACCOUNT_JSON and FIREBASE_DATABASE_URL are needed.")

import json
firebase_admin.initialize_app(credentials.Certificate(json.loads(raw)), {"databaseURL": url})
rtdb = db.reference("/")


def safe_key(text: str) -> str:
    return (text or "").strip().lower().replace(".", ",")


def main() -> None:
    users = rtdb.reference("users").get() or {}
    marked = stripped = replanned = indexed = 0

    for node, profile in users.items():
        if not isinstance(profile, dict):
            continue
        address = str(profile.get("email") or "").lower()
        if not address:
            continue

        kind = str(profile.get("accountType") or "").lower()
        if kind not in ("personal", "business"):
            rtdb.reference(f"users/{node}/accountType").set("personal")
            kind = "personal"
            marked += 1

        if kind != "personal":
            continue

        if profile.get("domains"):
            rtdb.reference(f"users/{node}/domains").delete()
            stripped += 1

        if str(profile.get("plan") or "").lower() == "pending":
            rtdb.reference(f"users/{node}/plan").set("free")
            replanned += 1

        entry = rtdb.reference(f"addresses/{safe_key(address)}").get()
        if not isinstance(entry, dict) or entry.get("uid") != profile.get("uid", entry.get("uid")):
            rtdb.reference(f"addresses/{safe_key(address)}").update({
                "address": address,
                "kind": "mailbox",
                "domain": address.split("@")[-1],
                "createdAt": datetime.now(timezone.utc).isoformat(),
            })
            indexed += 1

    print(f"marked personal: {marked}")
    print(f"domains removed: {stripped}")
    print(f"plan put back to free: {replanned}")
    print(f"addresses indexed: {indexed}")


if __name__ == "__main__":
    main()
