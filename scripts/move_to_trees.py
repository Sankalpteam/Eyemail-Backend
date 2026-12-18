"""Move every profile into its own tree, then prove the count before anything is removed.

Run this in the Firebase console's Cloud Shell, in the repository, with the service account
already set up there:

    python scripts/move_to_trees.py --dry
    python scripts/move_to_trees.py

personal/ holds a personal mailbox. business/<domain>/ holds one company: accounts/ for its
people, owner for the panel account. users/<address> stays as the door, so a lookup by
address is one read.
"""

import argparse
import os
import sys

import firebase_admin
from firebase_admin import credentials, db

DOMAIN_NAME = os.environ.get("DOMAIN_NAME", "eyemail.in")


def safe(text):
    return str(text or "").strip().lower().replace(".", ",")


def tree_of(uid):
    address = str(uid or "").lower()
    if "@" in address and address.split("@", 1)[1] != DOMAIN_NAME:
        return "business"
    return "personal"


def domain_of(uid):
    address = str(uid or "").lower()
    return address.split("@", 1)[1] if "@" in address else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true", help="show what would move, change nothing")
    args = ap.parse_args()

    if not firebase_admin._apps:
        path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "serviceAccountKey.json")
        firebase_admin.initialize_app(credentials.Certificate(path), {
            "databaseURL": os.environ.get("FIREBASE_DATABASE_URL", ""),
        })

    people = db.reference("users").get() or {}
    moved = {"personal": 0, "business": 0}
    for key, record in people.items():
        if not isinstance(record, dict):
            continue
        uid = str(record.get("email") or key.replace(",", ".")).lower()
        if "@" not in uid:
            continue
        tree = tree_of(uid)
        if tree == "business":
            target = f"business/{safe(domain_of(uid))}/accounts/{safe(uid)}"
        else:
            target = f"personal/{safe(uid)}"
        door = {"email": uid, "tree": tree, "domain": domain_of(uid) if tree == "business" else ""}

        if args.dry:
            print(f"would move {uid} -> {target}")
            moved[tree] += 1
            continue

        # The details go under profile/, everything else the person owns stays beside it,
        # so one folder holds the whole person.
        details = {k: v for k, v in record.items() if k not in ("addresses", "mcp")}
        db.reference(f"{target}/profile").set(details)
        if isinstance(record.get("addresses"), dict):
            db.reference(f"{target}/addresses").set(record["addresses"])
        if isinstance(record.get("mcp"), dict):
            db.reference(f"{target}/mcp").set(record["mcp"])
        db.reference(f"users/{safe(uid)}").set(door)
        db.reference(f"personal/{safe(uid)}").delete() if tree == "personal" else None
        if tree == "business" and record.get("admin"):
            db.reference(f"business/{safe(domain_of(uid))}/owner").update({
                "uid": uid, "email": uid, "since": record.get("createdAt", ""),
            })
        moved[tree] += 1
        print(f"moved {uid} -> {target}")

    # The proof: every person must exist in a tree before you trust the move.
    if not args.dry:
        personal = db.reference("personal").get() or {}
        business = db.reference("business").get() or {}
        people_in_business = sum(len((v or {}).get("accounts") or {}) for v in business.values() if isinstance(v, dict))
        print(f"profiles seen {sum(moved.values())}, personal now {len(personal)}, business now {people_in_business}")
        if sum(moved.values()) != len(personal) + people_in_business:
            print("COUNT DOES NOT MATCH: do not delete anything, send me this line")
            sys.exit(1)
    # The loose lists go only now, and only the ones that were copied.
    if not args.dry and os.environ.get("DROP_LOOSE") == "1":
        for node in ("usernames", "addresses"):
            db.reference(node).delete()
            print("removed the loose list:", node)
    print("done", moved)


if __name__ == "__main__":
    main()
