"""The personal plan: Rs 99 for 2 GB.

Kept apart from the business plans on purpose. A change here can never touch a company's
plan, its pool or its add-on space.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from shared.core import *  # noqa: F401,F403

# The only plan a personal mailbox can buy.
PLANS = {"plus": {"price": 99, "storage": 2 * 1024 * 1024 * 1024, "label": "2 GB"}}


def price_of(plan: str):
    found = PLANS.get(str(plan or "").lower())
    return found["price"] if found else None


def storage_of(plan: str) -> int:
    found = PLANS.get(str(plan or "").lower())
    return found["storage"] if found else 0


def grant(uid: str, stored: dict, ends: str, now: datetime) -> dict:
    """Give the personal mailbox the space it paid for, on the item the mailbox reads."""
    plan = str(stored.get("plan") or "").lower()
    # The free gigabyte stays: what is bought is added on top of it, so Rs 99 makes 3 GB.
    limit = FREE_STORAGE_LIMIT_BYTES + (storage_of(plan) or plan_storage_bytes(plan))
    try:
        from shared import identity

        identity.update_app(uid, {
            "plan": plan,
            "storageLimitBytes": limit,
            "planEndsAt": ends,
        }, "personal")
    except Exception as exc:
        print(f"[billing] personal grant failed for {uid}: {exc}", flush=True)

    current = read_profile(uid)
    if current:
        current["plan"] = plan
        current["planEndsAt"] = ends
        write_profile(uid, current)
    return {"status": "granted", "plan": plan, "side": "personal", "storageLimitBytes": limit}


def ends_for(months: int, now: datetime) -> str:
    return (now + timedelta(days=30 * int(months or 1))).isoformat()
