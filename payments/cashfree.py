"""Cashfree, behind a setting.

The provider is a setting, not the code, so another one can be added later without touching
the plans or the screens. Everything here is server to server: the browser never sees a
secret, and a plan is granted from the webhook, never from the page that says "paid".
"""

import base64
import hashlib
import hmac
import json
import os
import re

import requests

APP_ID = os.environ.get("CASHFREE_APP_ID", "")
SECRET = os.environ.get("CASHFREE_SECRET", "")
ENV = os.environ.get("CASHFREE_ENV", "production").lower()

BASE = "https://api.cashfree.com/pg" if ENV == "production" else "https://sandbox.cashfree.com/pg"

# What each plan costs and what it gives, in one place so the two cannot drift.
PLAN_PRICES = {
    "plus": 99,    # the one plan a personal mailbox can buy: Rs 99, 2 GB
    "basic": 49,
    "business": 99,
    "extra": 19,   # one more gigabyte, on top of any plan
}
PLAN_DAYS = 30

# How long a plan runs for, in months, and the words the page uses for it.
TERMS = {
    "monthly": 1,
    "six": 6,
    "yearly": 12,
}


def configured() -> bool:
    return bool(APP_ID and SECRET)


def _headers() -> dict:
    return {
        "x-client-id": APP_ID,
        "x-client-secret": SECRET,
        "x-api-version": "2023-08-01",
        "Content-Type": "application/json",
    }


def safe_id(text: str, limit: int = 50) -> str:
    """The provider takes letters, numbers, underscore and hyphen only, so an address is
    turned into one before it leaves. Nothing else about it changes."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", str(text or ""))[:limit]
    return cleaned or "customer"


def create_order(order_id: str, amount: int, customer_id: str, email: str, phone: str = "",
                 return_url: str = "") -> dict:
    """Make an order and return the id and the session the page needs."""
    order_id = safe_id(order_id, 45)
    customer_id = safe_id(customer_id, 45)
    payload = {
        "order_id": order_id,
        "order_amount": float(amount),
        "order_currency": "INR",
        "customer_details": {
            "customer_id": customer_id,
            "customer_email": email or "customer@eyemail.in",
            "customer_phone": phone or "9999999999",
        },
        "order_meta": {"return_url": return_url} if return_url else {},
    }
    res = requests.post(f"{BASE}/orders", headers=_headers(), json=payload, timeout=20)
    if res.status_code >= 300:
        raise RuntimeError(f"Cashfree refused the order: {res.status_code} {res.text[:200]}")
    return res.json()


def fetch_order(order_id: str) -> dict:
    res = requests.get(f"{BASE}/orders/{order_id}", headers=_headers(), timeout=20)
    if res.status_code >= 300:
        raise RuntimeError(f"Cashfree could not be read: {res.status_code}")
    return res.json()


def signature_ok(raw_body: bytes, timestamp: str, signature: str) -> bool:
    """The webhook is trusted only when it carries our signature over its own body."""
    if not (SECRET and timestamp and signature):
        return False
    signed = timestamp.encode() + raw_body
    expect = base64.b64encode(hmac.new(SECRET.encode(), signed, hashlib.sha256).digest()).decode()
    return hmac.compare_digest(expect, signature)


def order_of(body: dict) -> dict:
    """The parts of a webhook that matter, whatever else it carries."""
    data = body.get("data") or {}
    order = data.get("order") or {}
    payment = data.get("payment") or {}
    return {
        "orderId": str(order.get("order_id") or ""),
        "amount": float(order.get("order_amount") or 0),
        "status": str(payment.get("payment_status") or order.get("order_status") or ""),
        "type": str(body.get("type") or ""),
        "email": str((data.get("customer_details") or {}).get("customer_email") or ""),
        "reference": str(payment.get("cf_payment_id") or ""),
    }
