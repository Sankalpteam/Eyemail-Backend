"""The routes of one side. Shared helpers come from core; nothing here is imported by
the other side, so a change on one side cannot break the other."""

import uuid

from fastapi import APIRouter, File, Request, UploadFile

from shared.core import *  # noqa: F401,F403  the shared helpers and settings

router = APIRouter()

@router.post("/api/attachments")
async def upload_attachment(file: UploadFile = File(...), user=Depends(verify_caller)):
    """One file for one mail. It goes to R2; the mail keeps its key, name and size."""
    if not r2_on():
        raise HTTPException(status_code=503, detail="Attachments are not switched on yet.")
    uid = user["uid"]
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="That file is empty.")
    if len(data) > ATTACHMENT_MAX_BYTES:
        raise HTTPException(status_code=413, detail="That file is larger than 25 MB.")

    name = (file.filename or "file").strip()[:120]
    kind = (file.content_type or "application/octet-stream")[:80]
    key = f"{uid}/{secrets.token_urlsafe(16)}/{name}"
    try:
        r2_put(key, data, kind)
    except Exception as error:
        print(f"[attach] upload failed for {uid}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The file could not be stored just now.")
    return {"key": key, "name": name, "size": len(data), "type": kind}


@router.get("/api/attachments/{key:path}")
def download_attachment(key: str, user=Depends(verify_caller)):
    """The file, for its owner only. The key starts with the account id, so nobody else's
    key can be asked for."""
    uid = user["uid"]
    if not key.startswith(f"{uid}/"):
        raise HTTPException(status_code=404, detail="That file is not on this account.")
    try:
        data, kind = r2_get(key)
    except Exception as error:
        print(f"[attach] download failed {key}: {error}", flush=True)
        raise HTTPException(status_code=404, detail="That file is not there any more.")
    name = key.rsplit("/", 1)[-1]
    return Response(content=data, media_type=kind,
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/api/send-email")
def send_email(payload: SendEmailRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    user_ref = rtdb.reference(root_path(uid))
    user_data = mailbox_profile(uid, str(user.get("kind") or "personal"))

    if not user_data or not user_data.get("email"):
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

    # Attachments: only keys this account uploaded, and never more than the cap allows.
    files = []
    for item in (payload.attachments or [])[:ATTACHMENT_MAX_PER_MAIL]:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key.startswith(f"{uid}/"):
            raise HTTPException(status_code=400, detail="That attachment is not on this account.")
        files.append({
            "key": key,
            "name": str(item.get("name") or "file")[:120],
            "size": int(item.get("size") or 0),
            "type": str(item.get("type") or "application/octet-stream")[:80],
        })
    files_size = sum(f["size"] for f in files)
    if files_size > ATTACHMENT_MAX_BYTES:
        raise HTTPException(status_code=413, detail="The files together are larger than 25 MB.")

    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]
    msg_size = len(body.encode("utf-8")) + len(subject.encode("utf-8")) + 256 + files_size

    def store_message(owner_uid: str, folder: str, is_read: bool, recipient: str, files_for=None):
        from mailstore import adapter as mail_store

        doc = {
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
            # Kept beside the mail, so the reader can show them and a delete can free them.
            "attachments": files if files_for is None else files_for,
        }
        if mail_store.enabled():
            doc["id"] = uuid.uuid4().hex[:20]
            mail_store.add_message(owner_uid, doc, device="send")
            print(f"[send] r2 stored {folder} for {owner_uid} as {doc['id']}", flush=True)
            return doc["id"]
        written = fs_db.collection("users").document(owner_uid).collection("emails").add(doc)
        # Say where it went: the mailbox is read by the same uid, so a mismatch shows here.
        print(f"[send] stored {folder} for {owner_uid} as {written[1].id}", flush=True)
        return written[1].id

    # Same rule for the sender: old Trash is emptied before the mailbox is called full.
    try:
        if purge_old_trash(uid):
            user_data = read_profile(uid) or user_data
    except Exception as exc:
        print(f"[trash] purge before send failed for {uid}: {exc}", flush=True)

    # The space is kept on Indo Account's app item, so the check and the meter agree.
    sender_used, sender_limit = storage_figures(uid)
    sender_full = sender_used >= sender_limit
    if sender_full:
        raise HTTPException(
            status_code=507,
            detail=("Your storage is full. Empty Trash or delete some mail, "
                    "and sending works again."),
        )
    if sender_used + msg_size > sender_limit:
        raise HTTPException(
            status_code=507,
            detail="This mail is bigger than the space left. Free some space, then send again.",
        )

    # CASE A: every recipient is @eyemail.in -> deliver inside, no Brevo call
    if all(addr.endswith(f"@{DOMAIN_NAME}") for addr in all_recipients):
        for addr in all_recipients:
            target_uid = uid_for_address(addr)
            if not target_uid:
                raise HTTPException(status_code=404, detail=f"Address {addr} does not exist.")

            target_user_ref = rtdb.reference(root_path(target_uid))
            target_profile = read_profile(target_uid) or {}
            # A full mailbox must behave the same whether the mail comes from outside or
            # from another Eyemail address, or the quota means nothing.
            _t_used, _t_limit = storage_figures(target_uid)
            target_full = (_t_used + msg_size) > _t_limit
            if target_full:
                raise HTTPException(
                    status_code=507,
                    detail=f"The mailbox {addr} is full, so the mail was not delivered.",
                )

            # The recipient gets their own copy of each file, under their own prefix: a
            # key belongs to the account that uploaded it, and they must be able to open
            # what was sent to them after the sender deletes theirs.
            target_files = []
            for item in files:
                copy = dict(item)
                try:
                    data_bytes, kind = r2_get(item["key"])
                    copied = f"{target_uid}/{item['key'].split('/', 1)[-1]}"
                    r2_put(copied, data_bytes, kind)
                    copy["key"] = copied
                except Exception as exc:
                    print(f"[attach] copy to {addr} failed: {exc}", flush=True)
                target_files.append(copy)

            store_message(target_uid, "inbox", False, addr, files_for=target_files)
            storage_add(target_uid, msg_size)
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
        storage_add(uid, msg_size)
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
        send_via_brevo(sender_name, sender_email, to_email, subject, body, cc=cc_list, bcc=bcc_list, attachments=files)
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
    storage_add(uid, msg_size)

    return {"status": "sent", "delivery": "brevo", "to": to_email,
            "cc": cc_list,
            "ccText": ", ".join(cc_list), "bcc": bcc_list}


def _files_of(data: dict) -> list:
    """The attachments a mail carries, as a list of {key, name, size}."""
    raw = (data or {}).get("attachments")
    return [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []


def _drop_files(data: dict):
    """Remove a deleted mail's files from R2. A file that is gone already is not an error."""
    for item in _files_of(data):
        key = str(item.get("key") or "")
        if key:
            r2_delete(key)


def _files_bytes(data: dict) -> int:
    return sum(int(f.get("size") or 0) for f in _files_of(data))


@router.post("/api/messages/delete")
def delete_messages(payload: DeleteMessagesRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    ids = [str(i).strip() for i in payload.ids if str(i).strip()]

    if not ids:
        raise HTTPException(status_code=400, detail="No messages selected.")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Delete at most 100 messages at a time.")

    from mailstore import adapter as mail_store

    if mail_store.enabled():
        freed = 0
        deleted = 0
        for message_id in ids:
            _month, mail = mail_store.store().read_one(uid, message_id)
            if mail is None:
                continue
            freed += int(mail.get("length") or 0)
            freed += len(str(mail.get("subject") or "").encode()) + 256
            mail_store.remove_message(uid, message_id)
            deleted += 1
        if freed:
            storage_add(uid, -freed)
        return {"status": "deleted", "deleted": deleted, "freedBytes": freed}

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
        freed += _files_bytes(data)
        _drop_files(data)
        ref.delete()
        deleted += 1

    if freed:
        storage_add(uid, -freed)

    return {"status": "deleted", "deleted": deleted, "freedBytes": freed}


@router.post("/api/messages/empty-trash")
def empty_trash(user=Depends(verify_caller)):
    """Delete everything in Trash and give the space back."""
    uid = user["uid"]
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        rows, _total = mail_store.list_messages(uid, "trash", 1000)
        freed = 0
        deleted = 0
        for row in rows:
            freed += len(str(row.get("subject") or "").encode()) + 256
            if mail_store.remove_message(uid, row["id"]):
                deleted += 1
        if freed:
            storage_add(uid, -freed)
        return {"status": "emptied", "deleted": deleted, "freedBytes": freed}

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
        freed += _files_bytes(data)
        _drop_files(data)
        try:
            doc.reference.delete()
            deleted += 1
        except Exception as error:
            print(f"[trash] could not delete {doc.id}: {error}", flush=True)

    if freed:
        storage_add(uid, -freed)

    return {"status": "emptied", "deleted": deleted, "freedBytes": freed}


def _sns_signature_ok(message: dict) -> bool:
    """True only for a notification Amazon signed for our own topic.

    SNS signs a fixed list of fields. The certificate is fetched from Amazon's own host and
    must be one of theirs, or a stranger could sign a message with their own key and post
    mail into a mailbox.
    """
    kind = str(message.get("Type") or "")
    if kind not in ("Notification", "SubscriptionConfirmation", "UnsubscribeConfirmation"):
        return False
    topic = str(message.get("TopicArn") or "")
    ours = os.environ.get("SES_TOPIC_ARN", "").strip()
    if ours and topic != ours:
        return False
    if not ours and "eyemail-inbound" not in topic:
        return False

    fields = ["Message", "MessageId"]
    if kind == "Notification":
        fields = ["Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"]
    else:
        fields = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    # Amazon signs the fields one after another, each as "Name\nValue\n", with nothing
    # between them. An extra newline between fields breaks the signature.
    lines = []
    for name in fields:
        value = message.get(name)
        if value is None and name == "Subject":
            continue
        lines.append(f"{name}\n{value}\n")
    payload = "".join(lines).encode("utf-8")

    cert_url = str(message.get("SigningCertURL") or "")
    if not cert_url.startswith("https://sns.") or not cert_url.endswith(".amazonaws.com/") and ".amazonaws.com/" not in cert_url:
        return False
    try:
        cert = requests.get(cert_url, timeout=10).text
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        import base64

        public_key = x509.load_pem_x509_certificate(cert.encode()).public_key()
        signature = base64.b64decode(str(message.get("Signature") or ""))
        # Version 1 signs with SHA1, version 2 with SHA256. Amazon sends both, so both are
        # tried; checking only SHA1 refused every version 2 message.
        version = str(message.get("SignatureVersion") or "1")
        digest = hashes.SHA256() if version == "2" else hashes.SHA1()
        public_key.verify(signature, payload, padding.PKCS1v15(), digest)
        return True
    except Exception as error:
        print(f"[ses] signature check failed: {error}", flush=True)
        SES_HITS["lastStatus"] = f"signature error: {str(error)[:80]}"
        return False


# A small record of what Amazon has sent us, so a silent subscription can be told apart
# from one that never arrived. No mail content is kept here.
SES_HITS = {"count": 0, "lastType": "", "lastAt": "", "lastStatus": ""}


@router.get("/webhook/ses/seen")
def ses_seen():
    return SES_HITS


@router.post("/webhook/ses")
async def ses_inbound_webhook(request: Request, x_eyemail_secret: str = Header(None)):
    """Mail that arrived at a customer's own domain, on its way into the mailbox.

    Amazon puts the raw message in a bucket and tells us where. We read it, work out the
    person it is for, and hand it to the same place the other road hands its mail, so there
    is one path into a mailbox, not two.
    """
    # Amazon SNS cannot send our own header, so this road is opened by the SNS signature
    # instead: the message must be signed by Amazon, for our own topic. A shared secret is
    # still accepted, for a test that posts the notification by hand.
    incoming_secret = str(x_eyemail_secret or "").strip()
    expected = os.environ.get("SES_WEBHOOK_SECRET", "") or WEBHOOK_SECRET
    by_secret = bool(expected and incoming_secret and secrets.compare_digest(incoming_secret, expected))

    SES_HITS["count"] += 1
    SES_HITS["lastAt"] = datetime.now(timezone.utc).isoformat()
    try:
        body = await request.json()
    except Exception:
        SES_HITS["lastStatus"] = "not json"
        raise HTTPException(status_code=400, detail="The notification must be JSON.")
    if isinstance(body, dict):
        SES_HITS["lastType"] = str(body.get("Type") or "")
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="The notification must be a JSON object.")

    if not by_secret and not _sns_signature_ok(body):
        # A confirmation is only a GET to an Amazon address, so it is allowed to pass even
        # when the signature could not be checked, and the subscription never stays pending.
        confirm_url = str(body.get("SubscribeURL") or "")
        confirming = body.get("Type") == "SubscriptionConfirmation" and confirm_url.startswith(
            "https://sns.") and ".amazonaws.com/" in confirm_url
        if not confirming:
            SES_HITS["lastStatus"] = "403 signature"
            raise HTTPException(status_code=403, detail="Unauthorized.")

    event = body
    if body.get("Type") in ("Notification", "SubscriptionConfirmation") and body.get("Message"):
        if body["Type"] == "SubscriptionConfirmation":
            # SNS only counts a subscription once the endpoint visits its SubscribeURL.
            url = str(body.get("SubscribeURL") or "")
            if url.startswith("https://"):
                try:
                    requests.get(url, timeout=10)
                    print("[ses] subscription confirmed", flush=True)
                except Exception as error:
                    print(f"[ses] could not confirm the subscription: {error}", flush=True)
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
        SES_HITS["lastStatus"] = "400 no recipient"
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
        SES_HITS["lastStatus"] = "400 no content"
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
                SES_HITS["lastStatus"] = f"inbound {answer.status_code}: {answer.text[:100]}"
                print(f"[ses] inbound refused {to_addr}: {answer.status_code} {answer.text[:120]}", flush=True)
                continue
            delivered += 1
        except Exception as error:
            print(f"[ses] could not hand mail for {to_addr} on: {error}", flush=True)

    SES_HITS["lastStatus"] = f"delivered {delivered}"
    return {"status": "stored", "delivered": delivered}


@router.post("/webhook/inbound")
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
    # The address index answers first; the sign in record is the fallback, because the old
    # usernames index lived in a database we no longer use.
    target_uid = indexed_uid or uid_for_address(to_email)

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

    _used, _limit = storage_figures(target_uid)
    if _used >= _limit:
        # The sender is told the mailbox is full instead of losing the mail quietly.
        raise HTTPException(status_code=507, detail=f"Mailbox {to_email} is full.")
    target_used = _used

    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]
    msg_size = len(body.encode("utf-8")) + len(subject.encode("utf-8")) + 256

    score, reasons = spam_score(subject, body)
    target_folder = "spam" if score >= SPAM_THRESHOLD else "inbox"

    inbound_doc = {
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
        }
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        inbound_doc["id"] = uuid.uuid4().hex[:20]
        mail_store.add_message(target_uid, inbound_doc, device="inbound")
        stored_ref = type("Stored", (), {"id": inbound_doc["id"]})()
        print(f"[inbound] r2 stored for {target_uid} as {inbound_doc['id']}", flush=True)
    else:
        stored_ref = fs_db.collection("users").document(target_uid).collection("emails").add(inbound_doc)

    storage_add(target_uid, msg_size)
    _fresh = read_profile(target_uid) or {}
    _fresh["storageUsedBytes"] = int(_fresh.get("storageUsedBytes", 0) or 0) + msg_size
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
            held = push_load(target_uid)
            held["last"] = {
                "at": now_iso,
                "subject": subject or "(no subject)",
                "fcmSent": fcm_sent,
                "fcmError": fcm_error,
            }
            push_save(target_uid, held)
        except Exception:
            pass

    return {"status": "received", "to": to_email}


@router.post("/mcp/oauth/register")
def oauth_register(payload: OAuthRegisterRequest):
    """An app registers itself and gets a client id. No secret: this is a public client."""
    uris = [u.strip() for u in (payload.redirect_uris or []) if str(u).strip().startswith("https://")]
    if not uris:
        raise HTTPException(status_code=400, detail="A redirect address starting with https:// is required.")
    client_id = mcp_oauth.new_client_id()
    oauth_set("mcp_oauth_clients", client_id, {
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


@router.get("/mcp/oauth/authorize")
def oauth_authorize_page(request: Request):
    """The address an app sends the browser to.

    A sign in is a GET, because the browser is the one that goes there. Opening it used to
    answer "Method Not Allowed", which is what the person saw. Now it checks the app and the
    return address, and hands the browser to our own allow page with the same details.
    """
    q = request.query_params
    client_id = (q.get("client_id") or "").strip()
    redirect_uri = (q.get("redirect_uri") or "").strip()
    client = oauth_get("mcp_oauth_clients", client_id)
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


@router.post("/mcp/oauth/authorize")
def oauth_authorize(payload: OAuthAuthorizeRequest, request: Request, authorization: str = Header(None)):
    """The person pressed Allow, or did not. The app's name is remembered from here on."""
    client = oauth_get("mcp_oauth_clients", payload.client_id)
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

    # The browser may already be signed in from another tab; the session cookie says so.
    token = ""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ")[1].strip()
    if not token:
        token = (request.cookies.get("eyemail_session") or "").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Sign in to allow an app.")

    # Two kinds of sign in are accepted here: the session name the mailbox hands over after
    # the Indo Account sign in, and an old Firebase token. Without the first, Allow always
    # answered "Sign in again", because there is no Firebase session any more.
    uid = ""
    if token.startswith("sess_"):
        address, held = session_access(token)
        if held:
            uid = uid_for_address(address) or address
    if not uid:
        try:
            who = auth.verify_id_token(token)
            uid = who.get("uid", "")
        except Exception:
            raise HTTPException(status_code=401, detail="Sign in again to allow an app.")
    if not uid:
        raise HTTPException(status_code=401, detail="Sign in again to allow an app.")

    code = mcp_oauth.new_secret(24)
    oauth_set("mcp_oauth_codes", mcp_oauth.hash_token(code), {
        "uid": uid,
        "clientId": payload.client_id,
        "redirectUri": payload.redirect_uri,
        "challenge": payload.code_challenge,
        "expiresAt": mcp_oauth.code_expiry(),
    })
    _mcp_note_app(uid, client.get("clientName") or "An app")
    _oauth_note(payload.client_id, "allow", True, "code made")
    return back(code=code, state=payload.state)


@router.post("/mcp/oauth/token")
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
        entry = oauth_get("mcp_oauth_tokens", mcp_oauth.hash_token(payload.refresh_token))
        if not isinstance(entry, dict) or not entry.get("isRefresh") or mcp_oauth.is_expired(entry.get("expiresAt")):
            raise HTTPException(status_code=400, detail="That refresh token is not valid any more.")
        return _oauth_issue(entry["uid"], entry.get("clientId", ""))

    code_key = mcp_oauth.hash_token(payload.code)
    entry = oauth_get("mcp_oauth_codes", code_key)
    if not isinstance(entry, dict):
        raise HTTPException(status_code=400, detail="That code is not valid any more.")
    if mcp_oauth.is_expired(entry.get("expiresAt")):
        oauth_del("mcp_oauth_codes", code_key)
        raise HTTPException(status_code=400, detail="That code has expired. Start again.")
    # The specification lets a client leave the return address out of the exchange, because it
    # already sent it when the code was made. Demanding it here is what made a real client's
    # exchange fail, and the app reported that as account linking being required.
    if payload.redirect_uri and entry.get("redirectUri") != payload.redirect_uri:
        raise HTTPException(status_code=400, detail="The return address does not match.")
    if entry.get("challenge") and not mcp_oauth.pkce_ok(payload.code_verifier, entry["challenge"]):
        _oauth_note(entry.get("clientId", ""), "token", False, "code check failed")
        raise HTTPException(status_code=400, detail="The code check failed.")
    oauth_del("mcp_oauth_codes", code_key)
    return _oauth_issue(entry["uid"], entry.get("clientId", ""))


@router.post("/mcp/oauth/revoke")
async def oauth_revoke(request: Request):
    raw = await _oauth_payload(request)
    token = str(raw.get("token") or "")
    if token:
        oauth_del("mcp_oauth_tokens", mcp_oauth.hash_token(token))
    return {"status": "revoked"}


@router.post("/api/internal/compact-mail")
def compact_mail(x_api_key: str = Header(None)):
    """Folds each mailbox's events into its headers index and builds the search index.

    Called by Cloud Scheduler. Without this the search index never exists and the event
    files keep growing.
    """
    if not INTERNAL_API_SECRET or not x_api_key or not secrets.compare_digest(x_api_key, INTERNAL_API_SECRET):
        raise HTTPException(status_code=403, detail="Not allowed.")

    from mailstore import adapter as mail_store

    if not mail_store.enabled():
        return {"status": "off", "mailboxes": 0, "eventsRemoved": 0}

    done = 0
    removed = 0
    for uid in mail_store.all_mailboxes():
        try:
            removed += mail_store.compact(uid)
            done += 1
        except Exception as error:
            print(f"[compact] {uid} failed: {error}", flush=True)
    print(f"[compact] mailboxes={done} eventsRemoved={removed}", flush=True)
    return {"status": "ok", "mailboxes": done, "eventsRemoved": removed}


@router.get("/api/messages")
def list_messages(folder: str = "inbox", limit_count: int = 50, user=Depends(verify_caller)):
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

    # With MAIL_STORE=r2 the mailbox is read from the pack index, one read a month,
    # instead of one read for every mail.
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        try:
            rows, total = mail_store.list_messages(uid, wanted, take)
        except Exception as error:
            print(f"[messages] r2 read failed for {uid}: {error}", flush=True)
            raise HTTPException(status_code=503, detail="The mailbox could not be read just now.")
        print(f"[messages] r2 {uid} folder={wanted} found={total}", flush=True)
        return {"folder": wanted, "total": total, "messages": rows}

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
    print(f"[messages] {uid} folder={wanted} found={len(rows)}", flush=True)
    return {"folder": wanted, "total": len(rows), "messages": rows[:take]}


@router.get("/api/messages/{mail_id}")
def get_one_message(mail_id: str, user=Depends(verify_caller)):
    """One mail with its body, read out of the pack on R2.

    With the mail store on R2 the list carries headers only, so the reader asks for the
    body when a mail is opened: one byte range, not the whole month.
    """
    uid = user["uid"]
    from mailstore import adapter as mail_store

    if not mail_store.enabled():
        raise HTTPException(status_code=404, detail="The mail store is not switched on.")

    try:
        mail = mail_store.get_message(uid, mail_id)
    except Exception as error:
        print(f"[messages] r2 one failed uid={uid} id={mail_id}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="That mail could not be read just now.")
    if mail is None:
        raise HTTPException(status_code=404, detail="That mail was not found.")
    return {"message": mail}


@router.post("/api/messages/update")
def update_message(payload: dict, user=Depends(verify_caller)):
    """Change one mail: read, starred, folder, labels.

    The page used to write these straight to Firestore, which needs a Firebase session.
    With the Indo Account sign in there is none, so the server does the same small write for
    the mailbox it already owns.
    """
    uid = user["uid"]
    mail_id = str((payload or {}).get("id") or "").strip()
    patch = (payload or {}).get("patch") or {}
    if not mail_id or not isinstance(patch, dict) or not patch:
        raise HTTPException(status_code=400, detail="Nothing to change.")

    # The page sends trashedAt with a move to Trash, and a null with the way back.
    allowed = {"read", "starred", "folder", "labels", "trashedFrom", "trashedAt"}
    clean = {key: value for key, value in patch.items() if key in allowed}
    if not clean:
        raise HTTPException(status_code=400, detail="Nothing to change.")
    from mailstore import adapter as mail_store

    if mail_store.enabled():
        device = str((payload or {}).get("device") or "server")
        try:
            if not mail_store.patch_message(uid, mail_id, clean, device):
                raise HTTPException(status_code=404, detail="That mail was not found.")
        except HTTPException:
            raise
        except Exception as error:
            print(f"[messages] r2 update failed uid={uid} id={mail_id}: {error}", flush=True)
            raise HTTPException(status_code=503, detail="The mail could not be changed just now.")
        return {"status": "updated", "id": mail_id}

    try:
        ref = fs_db.collection("users").document(uid).collection("emails").document(mail_id)
        ref.update(clean)
    except Exception as error:
        print(f"[messages] update failed uid={uid} id={mail_id}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The mail could not be changed just now.")
    return {"status": "updated", "id": mail_id}


class DraftRequest(BaseModel):
    """A draft as the composer holds it."""

    to: str = ""
    subject: str = ""
    body: str = ""
    cc: List[str] = Field(default_factory=list)
    attachments: List[dict] = Field(default_factory=list)


@router.post("/api/messages/draft")
def save_draft(payload: DraftRequest, user=Depends(verify_caller)):
    """Keep a draft in the drafts folder.

    The app wrote drafts straight to Firestore, which needs a Firebase session. With the
    Indo Account sign in there is none, so the server writes the same document.
    """
    uid = user["uid"]
    profile = mailbox_profile(uid, str(user.get("kind") or "personal"))
    address = str(profile.get("email") or "").lower()
    now_iso = datetime.now(timezone.utc).isoformat()
    doc = {
        "from": address,
        "fromName": str(profile.get("name") or "Me"),
        "to": payload.to.strip().lower(),
        "cc": ", ".join(x.strip().lower() for x in (payload.cc or []) if x.strip()),
        "subject": payload.subject,
        "body": payload.body,
        "snippet": re.sub(r"\s+", " ", payload.body)[:120],
        "folder": "drafts",
        "read": True,
        "starred": False,
        "createdAt": now_iso,
        # A draft keeps its files too, so closing the composer does not lose them.
        "attachments": [
            {
                "key": str(f.get("key") or ""),
                "name": str(f.get("name") or "file")[:120],
                "size": int(f.get("size") or 0),
                "type": str(f.get("type") or "application/octet-stream")[:80],
            }
            for f in (payload.attachments or [])
            if isinstance(f, dict) and str(f.get("key") or "").startswith(f"{uid}/")
        ],
    }
    try:
        added = fs_db.collection("users").document(uid).collection("emails").add(doc)
    except Exception as error:
        print(f"[messages] draft failed uid={uid}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The draft could not be saved just now.")
    return {"status": "saved", "id": added.id}


@router.post("/mcp")
@router.post("/mcp/{token}")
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
            # What the protocol expects on a 401: the client then reads our discovery
            # document instead of guessing where the sign in lives.
            headers={
                "WWW-Authenticate": (
                    f'Bearer resource_metadata="{_oauth_base()}/.well-known/oauth-protected-resource"'
                )
            },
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
        last = mcp_get(uid, "lastCall", {}) or {}
        last.update({
            "method": str((first or {}).get("method") or ""),
            "client": str(((first or {}).get("params") or {}).get("clientInfo", {}).get("name") or "")
            if isinstance(first, dict) else "",
            "answered": "none" if answer is None else "ok",
            "error": "" if answer is None or "error" not in (answer or {}) else str(answer["error"])[:120],
        })
        mcp_set(uid, "lastCall", last)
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


@router.get("/mcp/{token}/debug")
async def mcp_debug(token: str):
    """The last call on this address, so a failing connector can be diagnosed in words."""
    uid = _mcp_uid_for(token)
    if not uid:
        return JSONResponse(status_code=401, content={
            "addressLive": False,
            "hint": "This address is not one of ours any more. Copy the one in Settings, Connections.",
        })
    last = mcp_get(uid, "lastCall", {}) or {}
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


@router.get("/api/mcp/health")
def mcp_health(user=Depends(verify_caller)):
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


@router.get("/mcp")
async def mcp_root(request: Request):
    """Opening the base address in a browser used to answer a bare error."""
    if _wants_a_page(request):
        return Response(content=MCP_BROWSER_PAGE, media_type="text/html")
    return JSONResponse(status_code=405, content={"error": "Use POST with a connector address."})


@router.get("/mcp/{token}")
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


@router.get("/api/mcp/link")
def mcp_link(user=Depends(verify_caller)):
    """The one address this person gives to apps, and who has used it."""
    uid = user["uid"]
    stored = mcp_get(uid, "link", {}) or {}
    apps = mcp_get(uid, "apps", {}) or {}
    blocked = mcp_get(uid, "blocked", {}) or {}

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


@router.post("/api/mcp/link")
def mcp_make_link(user=Depends(verify_caller)):
    """Make the address, or regenerate it.

    Regenerating is the big switch: a new address, and every app that was using the old one
    is cut off at once, because the old address stops existing.
    """
    uid = user["uid"]
    old = mcp_get(uid, "link", {}) or {}
    if old.get("value"):
        mcp_token_remove(old["value"])

    token = new_token()
    now_iso = datetime.now(timezone.utc).isoformat()
    mcp_token_put(token, uid)
    mcp_set(uid, "link", {"value": token, "createdAt": now_iso})
    # A new address means a clean list: the old apps can no longer reach anything.
    mcp_clear(uid, "apps")
    mcp_clear(uid, "blocked")
    purged = _mcp_oauth_purge(uid)
    return {
        "address": f"{CONNECTOR_BASE_URL}/mcp/{token}",
        "createdAt": now_iso,
        "cleared": purged,
    }


@router.post("/api/mcp/apps/{app_key}/revoke")
def mcp_block_app(app_key: str, user=Depends(verify_caller)):
    """Stop one app, without touching the others.

    With one address per person, this is a block by the name the app announces itself with.
    Said plainly: a different app could announce the same name, and the same app could
    announce a different one, so this is a lock on a door, not a wall. Regenerating the
    address is the wall.
    """
    uid = user["uid"]
    apps = mcp_get(uid, "apps", {}) or {}
    app = apps.get(app_key) if isinstance(apps, dict) else None
    if not isinstance(app, dict):
        raise HTTPException(status_code=404, detail="That app has not used this address.")
    client_id = str(app.get("clientId") or "")
    apps.pop(app_key, None)
    mcp_set(uid, "apps", apps)
    if client_id:
        _mcp_oauth_purge(uid, client_id)
    # The app still works, because a name is not a permission. The note only stops the name
    # from coming back into the list, which is what Revoke is for.
    blocked = mcp_get(uid, "blocked", {}) or {}
    blocked[app_key] = {
        "name": app.get("name", ""),
        "revokedAt": datetime.now(timezone.utc).isoformat(),
    }
    mcp_set(uid, "blocked", blocked)
    return {"status": "revoked", "name": app.get("name", "")}


@router.post("/api/mcp/apps/{app_key}/allow")
def mcp_allow_app(app_key: str, user=Depends(verify_caller)):
    """Let that app in again, for when it was blocked by mistake."""
    uid = user["uid"]
    blocked = mcp_get(uid, "blocked", {}) or {}
    entry = blocked.pop(app_key, None)
    mcp_set(uid, "blocked", blocked)
    # Back in the list as blocked-free, with the name it had, so the person sees what they allowed.
    if isinstance(entry, dict) and entry.get("name"):
        apps = mcp_get(uid, "apps", {}) or {}
        apps[app_key] = {
            "name": entry.get("name"),
            "firstSeen": datetime.now(timezone.utc).isoformat(),
            "lastUsedAt": "",
            "uses": 0,
        }
        mcp_set(uid, "apps", apps)
    return {"status": "allowed"}



class AccountDeletedRequest(BaseModel):
    """What Indo Account sends when a person deletes their account."""

    eyemail_id: str = ""


def _internal_key_ok(request: Request):
    """The shared secret, from either header name the other side may use."""
    given = (
        request.headers.get("x-internal-key")
        or request.headers.get("x-api-key")
        or ""
    ).strip()
    if not INTERNAL_API_SECRET or not given or not secrets.compare_digest(given, INTERNAL_API_SECRET):
        raise HTTPException(status_code=403, detail="Unauthorized internal service request")
    return True


@router.post("/api/internal/account-deleted")
def internal_account_deleted(payload: AccountDeletedRequest, request: Request):
    """A person deleted their Indo Account, so the mailbox they had here goes with it.

    Nothing else calls this: the mail lives in Firestore, and only this side can remove it.
    A missing mailbox answers 404, which the caller treats as already done.
    """
    _internal_key_ok(request)
    address = (payload.eyemail_id or "").strip().lower()
    if not address or "@" not in address:
        raise HTTPException(status_code=400, detail="Say which address was deleted.")

    uid = uid_for_address(address) or address
    removed = 0
    try:
        mails = fs_db.collection("users").document(uid).collection("emails")
        for doc in mails.stream():
            doc.reference.delete()
            removed += 1
        for name in ("link", "apps", "blocked"):
            try:
                mcp_clear(uid, name)
            except Exception:
                pass
        try:
            fs_db.collection("users").document(uid).delete()
        except Exception:
            pass
        try:
            for doc in fs_db.collection("mcpTokens").where("uid", "==", uid).stream():
                doc.reference.delete()
        except Exception:
            pass
        try:
            for doc in fs_db.collection("sessions").where("address", "==", address).stream():
                doc.reference.delete()
        except Exception:
            pass
    except Exception as error:
        print(f"[account] delete failed for {address}: {error}", flush=True)
        raise HTTPException(status_code=500, detail="The mailbox could not be removed.")

    if removed == 0:
        # No mail is not the same as no mailbox; say what was done either way.
        print(f"[account] {address} had no mail to remove", flush=True)

    print(f"[account] {address} removed: {removed} messages", flush=True)
    return {"status": "deleted", "eyemail_id": address, "messages": removed}
