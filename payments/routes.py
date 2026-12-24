"""Billing: the one place a plan is bought and granted.

It belongs to no side. A personal mailbox buys its 2 GB here, and a company buys its plan
and its extra space here too, so the money code sits on its own and neither side can break
the other by changing it.
"""

from fastapi import APIRouter, Request, Response

from shared.core import *  # noqa: F401,F403  the shared helpers and settings
from payments import cashfree as billing

router = APIRouter()

@router.get("/api/billing/status")
def billing_status(user=Depends(verify_caller)):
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


@router.post("/api/billing/order")
def billing_create_order(payload: BillingOrderRequest, user=Depends(verify_caller)):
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

    fs_db.collection("billingOrders").document(order_id).set({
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


@router.get("/api/billing/done")
def billing_done(order: str = ""):
    """Where the provider sends the person back. It says nothing about the money.

    It also does not leave them on a dead page: they are taken to the panel, which asks the
    server whether the plan is on yet. The money is still confirmed by the webhook alone.
    """
    site = os.environ.get("SITE_URL", "https://eyemail.indoworkspace.in").rstrip("/")
    target = f"{site}/personal/mail/?settings=1"

    # The provider is asked directly: a webhook that was never registered must not leave a
    # paid plan ungranted. The answer is checked, never taken from the browser.
    if order:
        try:
            found = fs_db.collection("billingOrders").document(order).get()
            stored = (found.to_dict() or {}) if found.exists else None
            if isinstance(stored, dict) and stored.get("status") != "paid":
                answer = billing.fetch_order(order)
                if str(answer.get("order_status") or "").upper() == "PAID":
                    _settle_order({
                        "orderId": order,
                        "status": "PAID",
                        "type": "PAYMENT_SUCCESS_WEBHOOK",
                        "reference": str(answer.get("cf_payment_id") or ""),
                    })
        except Exception as exc:
            print(f"[billing] return check failed for {order}: {exc}", flush=True)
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


@router.post("/webhook/cashfree")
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
    return _settle_order(info)


def _settle_order(info: dict):
    """Grant what an order paid for, once. Used by the webhook and by the return page."""
    order_id = info["orderId"]
    order_doc = fs_db.collection("billingOrders").document(order_id)
    found = order_doc.get()
    stored = (found.to_dict() or {}) if found.exists else None
    if not isinstance(stored, dict):
        return {"status": "unknown order"}

    uid = str(stored.get("uid") or "")
    plan = str(stored.get("plan") or "")
    paid = info["status"].upper() in ("SUCCESS", "PAID") or "SUCCESS" in info["type"].upper()

    if not paid:
        order_doc.update({"status": "not paid", "seen": info})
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
        order_doc.update({
            "status": "paid", "paidAt": now.isoformat(), "granted": f"{quantity} GB added",
        })
        return {"status": "granted", "plan": "extra", "quantity": quantity}
    # The space and the plan live on Indo Account's app item: that is where the mailbox
    # reads its limit from, so the grant has to land there to be real.
    try:
        from shared import identity

        identity.update_app(uid, {
            "plan": plan,
            "storageLimitBytes": plan_storage_bytes(plan),
            "planEndsAt": ends,
        }, str((current or {}).get("accountType") or "personal").lower() or "personal")
    except Exception as exc:
        print(f"[billing] app item grant failed for {uid}: {exc}", flush=True)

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
    order_doc.update({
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

