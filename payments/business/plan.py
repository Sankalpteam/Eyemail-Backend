"""The business plans: Rs 49 and Rs 99, plus extra space sold by the gigabyte.

Kept apart from the personal plan on purpose, so a change here can never touch a personal
mailbox, and the other way round.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from shared.core import *  # noqa: F401,F403

PLANS = {
    "basic": {"price": 49, "storage": 2 * 1024 * 1024 * 1024, "label": "2 GB"},
    "business": {"price": 99, "storage": 5 * 1024 * 1024 * 1024, "label": "5 GB"},
    "extra": {"price": 19, "storage": 0, "label": "1 GB add-on"},
}


def price_of(plan: str):
    found = PLANS.get(str(plan or "").lower())
    return found["price"] if found else None


def storage_of(plan: str) -> int:
    found = PLANS.get(str(plan or "").lower())
    return found["storage"] if found else 0


def grant(uid: str, stored: dict, ends: str, now: datetime) -> dict:
    """Give a company its plan or its extra space, on the company pool as well as the item."""
    plan = str(stored.get("plan") or "").lower()
    current = read_profile(uid)
    company = str((current or {}).get("orgDomain") or "")

    if plan == "extra":
        quantity = int(stored.get("quantity", 1) or 1)
        added = quantity * 1024 * 1024 * 1024
        if current:
            current["extraBytes"] = int(current.get("extraBytes", 0) or 0) + added
            current["storageLimitBytes"] = int(current.get("storageLimitBytes", 0) or 0) + added
            write_profile(uid, current)
        try:
            from shared import identity

            used, limit = storage_figures(uid, "business")
            identity.update_app(uid, {"storageLimitBytes": limit + added}, "business")
        except Exception as exc:
            print(f"[billing] extra space grant failed for {uid}: {exc}", flush=True)
        if company:
            _org_ref(company, "storage/limitBytes").transaction(
                lambda now_limit: int(now_limit or 0) + added
            )
        return {"status": "granted", "plan": "extra", "quantity": quantity, "side": "business"}

    limit = storage_of(plan) or plan_storage_bytes(plan)
    try:
        from shared import identity

        identity.update_app(uid, {
            "plan": plan,
            "storageLimitBytes": limit,
            "planEndsAt": ends,
        }, "business")
    except Exception as exc:
        print(f"[billing] business grant failed for {uid}: {exc}", flush=True)

    if current:
        current["plan"] = plan
        current["planEndsAt"] = ends
        write_profile(uid, current)
    if company:
        _org_ref(company, "plan").set(plan)
        _org_ref(company, "storage/limitBytes").set(limit)
    return {"status": "granted", "plan": plan, "side": "business", "storageLimitBytes": limit}


def ends_for(months: int, now: datetime) -> str:
    return (now + timedelta(days=30 * int(months or 1))).isoformat()
