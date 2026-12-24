"""The routes of one side. Shared helpers come from core; nothing here is imported by
the other side, so a change on one side cannot break the other."""

from fastapi import APIRouter, Response

from shared.core import *  # noqa: F401,F403  the shared helpers and settings

router = APIRouter()

@router.get("/health")
def health_check():
    """UptimeRobot ping endpoint to keep Render awake 24/7"""
    return {"status": "ok", "service": "eyemail-dual-db-backend", "timestamp": datetime.now(timezone.utc).isoformat()}


@router.get("/api/check-username/{raw_username}")
def check_username(raw_username: str):
    username = validate_username_format(raw_username)
    safe_user = rtdb_safe_key(username)
    existing = rtdb.reference(f"usernames/{safe_user}").get()
    return {
        "username": username,
        "email": f"{username}@{DOMAIN_NAME}",
        "available": existing is None
    }


@router.post("/api/auth/register-mailbox")
def register_mailbox(payload: RegisterMailboxRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    username = validate_username_format(payload.username)
    safe_user = rtdb_safe_key(username)
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    clean_name = payload.name.strip() or username
    recovery_email = payload.recovery_email.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat()

    node = user_node(uid)
    user_ref = rtdb.reference(f"users/{node}")
    existing_user = user_ref.get()
    if existing_user:
        return {"status": "exists", "profile": existing_user}
    if read_profile(uid):
        return {"status": "exists", "profile": read_profile(uid)}

    # The recovery address must be proven before the mailbox is created.
    verified = rtdb.reference(pending_path(uid, "verified")).get()
    if not verified:
        raise HTTPException(status_code=403, detail="Verify your recovery email first.")
    if int(time.time()) > int(verified.get("expiresAt", 0)):
        rtdb.reference(f"pending/{user_node(uid)}").delete()
        raise HTTPException(status_code=403, detail="Verification expired. Please verify again.")
    if (verified.get("recoveryEmail") or "").lower() != recovery_email:
        raise HTTPException(status_code=400, detail="Recovery email does not match the one you verified.")

    # Two people can pick the same name in the same second, and a read-then-write let both
    # through: the second overwrote the first, and the first person's mail then arrived in
    # the second person's mailbox. The claim is a transaction so only one can win.
    username_ref = rtdb.reference(f"usernames/{safe_user}")

    class _Taken(Exception):
        pass

    def claim(current):
        if current is None:
            return uid
        if resolve_uid(current) == uid:
            return uid
        raise _Taken()

    try:
        username_ref.transaction(claim)
    except _Taken:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} is already taken.")
    except Exception as exc:
        print(f"[signup] claim failed for {eyemail_address}: {exc}", flush=True)
        raise HTTPException(status_code=503, detail="Could not reserve that address just now. Try again.")

    # The one place receiving looks: address to account.
    _address_index_set(eyemail_address, uid, kind="mailbox", domain=DOMAIN_NAME)
    own_ref(uid, f"addresses/{_safe_address(eyemail_address)}").set({
        "address": eyemail_address,
        "kind": "mailbox",
        "domain": DOMAIN_NAME,
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })

    # Save user profile & quota in Realtime Database
    # Only what the mail product needs. The address is the uid, so it is stored
    # once as email; the local part is derived, never copied. Nothing about a
    # person's identity beyond this belongs here.
    kind = (payload.account_type or "personal").strip().lower()
    if kind not in ("personal", "business"):
        kind = "personal"

    profile_data = {
        "name": clean_name,
        "email": eyemail_address,
        "recoveryEmail": recovery_email,
        "recoveryVerified": True,
        # Only a business mailbox records a kind and a plan. A personal one is personal by
        # being absent, and free is the default, so neither is written for it.
        "storageUsedBytes": 512,
        "storageLimitBytes": plan_storage_bytes("basic" if kind == "business" else "free"),
        "createdAt": now_iso,
    }
    if kind == "business":
        # A business mailbox is never free: it waits for the plan it chose.
        profile_data["accountType"] = "business"
        profile_data["plan"] = "pending"

    # The agreement, kept as a fact with a date: which words were accepted, and when.
    # Without this there is no way to answer "I never agreed to that" later.
    if payload.terms_version or payload.terms_accepted_at:
        profile_data["terms"] = {
            "version": (payload.terms_version or "unstated").strip()[:32],
            "acceptedAt": (payload.terms_accepted_at or now_iso).strip()[:40],
            "page": f"/settings/terms-of-use/",
        }
    try:
        write_profile(uid, profile_data)
    except Exception as exc:
        print(f"[signup] profile write failed for {eyemail_address}: {exc}", flush=True)
        try:
            if resolve_uid(username_ref.get()) == uid:
                username_ref.delete()
        except Exception:
            pass
        raise HTTPException(status_code=503, detail="Could not create the mailbox just now. Try again.")

    # Save Welcome Email in Cloud Firestore
    fs_db.collection("users").document(uid).collection("emails").add({
        "from": f"welcome@{DOMAIN_NAME}",
        "fromName": "Eyemail Team",
        "to": eyemail_address,
        "subject": f"Welcome to Eyemail, {clean_name}!",
        "body": (
            f"Hi {clean_name},\n\n"
            f"Your {eyemail_address} mailbox is active with 2FA OTP protection and 1 GB free storage.\n\n"
            f"You can send and receive emails with Gmail, Yahoo, and other Eyemail users instantly.\n\n"
            f"— Team Eyemail"
        ),
        "snippet": f"Hi {clean_name}, your {eyemail_address} mailbox is now active.",
        "folder": "inbox",
        "read": False,
        "starred": True,
        "timestamp": firestore.SERVER_TIMESTAMP,
        "createdAt": now_iso,
    })

    # The account exists now, so nothing about the signup is needed any more.
    rtdb.reference(f"pending/{user_node(uid)}").delete()

    return {"status": "created", "profile": profile_data}


@router.get("/api/user/profile")
def get_user_profile(user=Depends(verify_caller)):
    uid = user["uid"]
    purge_old_trash(uid)

    # Who the person is now comes from Indo Account. Their answer is the truth; the local
    # record is only read while their side is switched off, so nothing breaks in between.
    from shared import identity

    profile = None
    kind = str(user.get("kind") or "personal")
    answer = identity.profile(uid, kind)
    if isinstance(answer, dict) and answer.get("eyemail_id"):
        profile = read_profile(uid) or {}
        profile = dict(profile)
        profile["email"] = answer.get("eyemail_id")
        profile["accountType"] = kind
        if answer.get("secondary_email"):
            profile["recoveryEmail"] = answer.get("secondary_email")
        app_item = identity.app_item(uid, kind) or {}
        for field in ("plan", "planRenewalAt", "storageUsedBytes", "storageLimitBytes"):
            if app_item.get(field) is not None:
                profile[field] = app_item[field]
        if not read_profile(uid):
            profile.setdefault("createdAt", answer.get("created_at"))
            profile.setdefault("storageUsedBytes", 0)
            profile.setdefault("storageLimitBytes", 1024 ** 3)

    if profile is None:
        profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found in Realtime Database")

    # A mailbox made before the limit was stored has no limit field, and the site then
    # showed "0 GB" and a meter that looked broken. Answer with the numbers always.
    used, limit, _full = storage_state(profile)
    used += _draft_bytes(uid)
    profile = dict(profile)
    # Their app item is the truth about the plan and the space. The local numbers are only
    # the fallback while their side is switched off.
    from shared import identity

    app_item = identity.app_item(uid, str(user.get("kind") or "personal")) or {}
    profile["storageUsedBytes"] = app_item.get("storageUsedBytes", used)
    profile["storageLimitBytes"] = app_item.get("storageLimitBytes", limit)
    for field in ("plan", "planRenewalAt", "connectorLink"):
        if app_item.get(field) is not None:
            profile[field] = app_item[field]
    return {"profile": profile}


@router.post("/api/auth/indo-exchange")
def indo_exchange(payload: dict, response: Response):
    """Swap the one-time code from Indo Account for a session of our own.

    The person typed their password on their page, never here. What reaches us is a code that
    lives sixty seconds and works once, so nothing secret passes through this server.
    """
    from shared import identity

    code = str((payload or {}).get("code") or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="No code was given.")
    if not identity.enabled():
        raise HTTPException(status_code=503, detail="Sign in is not connected yet.")

    answer = identity.exchange_code(code)
    if isinstance(answer, dict) and answer.get("status"):
        # Their refusal, passed on as it came, so the browser is not left guessing.
        raise HTTPException(
            status_code=400,
            detail=f"Indo Account answered {answer.get('status')}: {str(answer.get('body') or '')[:200]}",
        )
    if not isinstance(answer, dict) or not answer.get("access_token"):
        raise HTTPException(status_code=400, detail="No token came back for this code.")

    token = str(answer["access_token"])
    # Their answer already names the person, so no second call is needed to learn it. The
    # check is only a fallback for an answer that leaves it out.
    address = ""
    # Whatever they call the field, the address is the only value with an @ in it.
    for key in ("user_id", "eyemail_id", "email", "identifier", "sub"):
        value = answer.get(key)
        if isinstance(value, str) and "@" in value:
            address = value.strip().lower()
            break
    if not address:
        for value in answer.values():
            if isinstance(value, str) and "@" in value and " " not in value:
                address = value.strip().lower()
                break
    check_status = 0
    if "@" not in address:
        check_status, who = identity.token_still_good(token, with_status=True)
        who = who or {}
        address = str(who.get("user_id") or who.get("eyemail_id") or who.get("email") or "").strip().lower()
    if "@" not in address:
        # Name the fields and the shape, never the values: enough to see what came back.
        fields = ", ".join(sorted(str(k) for k in answer.keys())) or "none"
        owner = answer.get("user_id")
        shape = f"{type(owner).__name__}, has@={'@' in str(owner)}, len={len(str(owner or ''))}"
        raise HTTPException(
            status_code=400,
            detail=(
                f"The token came back but its owner could not be read. Fields: {fields}. "
                f"user_id: {shape}. Token check: HTTP {check_status}."
            ),
        )

    # The tokens stay on our side; the page is handed a short session name instead, so an
    # hour later it can be refreshed without the person signing in again.
    sid = session_new(
        address,
        token,
        str(answer.get("refresh_token") or ""),
        int(answer.get("expires_in") or 3600),
    )
    # Our own session, for our own pages, with the token kept server side only.
    response.set_cookie(
        "eyemail_session",
        sid,
        max_age=30 * 24 * 3600,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return {
        "address": address,
        "token": sid,
        "expires_in": answer.get("expires_in"),
    }


@router.post("/api/auth/signup")
def public_signup(payload: PublicSignupRequest):
    """Create the Firebase account with uid = username@eyemail.in, then mail a code.

    The uid has to be chosen by the server: a client signup gets a random uid, and
    we want one identifier for the login, the profile and the mailbox.
    """
    username = validate_username_format(payload.username)
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    clean_name = (payload.name or "").strip() or username
    recovery_email = (payload.recovery_email or "").strip().lower()
    password = payload.password or ""

    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")
    if len(password) > 128:
        raise HTTPException(status_code=400, detail="Password is too long.")

    safe_user = rtdb_safe_key(username)

    def _taken(name: str) -> bool:
        if rtdb.reference(f"usernames/{rtdb_safe_key(name)}").get() is not None:
            return True
        try:
            auth.get_user(f"{name}@{DOMAIN_NAME}")
            return True
        except auth.UserNotFoundError:
            return False
        except Exception:
            return False

    if _taken(username) and payload.auto_address:
        # The same first name is common. Take the next free one rather than stopping.
        for n in range(2, 40):
            candidate = f"{username[:26]}{n}"
            if not _taken(candidate):
                username = candidate
                eyemail_address = f"{username}@{DOMAIN_NAME}"
                safe_user = rtdb_safe_key(username)
                break
        else:
            raise HTTPException(status_code=409, detail="Too many mailboxes share that name. Try another name.")

    if rtdb.reference(f"usernames/{safe_user}").get() is not None:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} is already taken.")

    try:
        auth.get_user(eyemail_address)
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except auth.UserNotFoundError:
        pass
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Could not check the address.")

    try:
        auth.create_user(
            uid=eyemail_address,
            email=eyemail_address,
            password=password,
            display_name=clean_name,
            email_verified=True,
        )
    except auth.EmailAlreadyExistsError:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except auth.UidAlreadyExistsError:
        raise HTTPException(status_code=409, detail=f"{eyemail_address} already has a login. Sign in instead.")
    except Exception:
        raise HTTPException(status_code=500, detail="Could not create the account.")

    now = int(time.time())
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    sweep_pending()

    otp_ref = rtdb.reference(pending_path(eyemail_address, "otp"))
    otp_ref.set({
        "otp": otp_code,
        "recoveryEmail": recovery_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS,
        "attempts": 0,
        "sentAt": now,
    })

    body = (
        f"Welcome to Eyemail.\n\n"
        f"Your verification code is:\n\n"
        f"{otp_code}\n\n"
        f"Enter it on the signup page to activate {eyemail_address}. It expires in 10 minutes.\n\n"
        f"— Team Eyemail"
    )
    subject = f"{otp_code} is your Eyemail verification code"
    now_iso = datetime.now(timezone.utc).isoformat()

    if recovery_email.endswith(f"@{DOMAIN_NAME}"):
        # Our own address needs no outside door: the code goes straight into that mailbox,
        # so a recovery address on eyemail.in works with no mail service switched on.
        target_uid = uid_for_address(recovery_email)
        if not target_uid:
            raise HTTPException(
                status_code=404,
                detail=f"{recovery_email} does not exist. Use an address that is already open.",
            )
        try:
            fs_db.collection("users").document(target_uid).collection("emails").add({
                "from": f"security@{DOMAIN_NAME}",
                "fromName": "Eyemail",
                "to": recovery_email,
                "subject": subject,
                "body": body,
                "snippet": f"Your Eyemail verification code is {otp_code}.",
                "folder": "inbox",
                "read": False,
                "starred": False,
                "timestamp": firestore.SERVER_TIMESTAMP,
                "createdAt": now_iso,
            })
        except Exception as error:
            print(f"[signup-otp] internal delivery failed for {recovery_email}: {error}", flush=True)
            raise HTTPException(status_code=503, detail="The code could not be delivered just now.")
    else:
        send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", recovery_email, subject, body)

    return {
        "status": "otp_sent",
        "email": eyemail_address,
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS,
    }


@router.post("/api/auth/send-signup-otp")
def send_signup_otp(payload: SignupOtpRequest, user=Depends(verify_caller)):
    uid = user["uid"]

    if read_profile(uid):
        raise HTTPException(status_code=409, detail="This account is already registered. Please sign in.")

    recovery_email = payload.recovery_email.strip().lower()
    sweep_pending()
    otp_ref = rtdb.reference(pending_path(uid, "otp"))
    previous = otp_ref.get() or {}
    now = int(time.time())

    last_sent = int(previous.get("sentAt", 0))
    if last_sent and now - last_sent < 60:
        raise HTTPException(status_code=429, detail=f"Please wait {60 - (now - last_sent)}s before asking for another code.")
    take_slot(usage_path(uid, "limits/otp"), max_count=10, window_seconds=3600)

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    otp_ref.set({
        "otp": otp_code,
        "recoveryEmail": recovery_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS,
        "attempts": 0,
        "sentAt": now,
    })

    body = (
        f"Welcome to Eyemail.\n\n"
        f"Your verification code is:\n\n"
        f"{otp_code}\n\n"
        f"Enter it on the signup page to activate your mailbox. It expires in 10 minutes.\n\n"
        f"— Team Eyemail"
    )
    send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", recovery_email,
                   f"{otp_code} is your Eyemail verification code", body)

    return {
        "status": "otp_sent",
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS,
    }


@router.post("/api/auth/verify-signup-otp")
def verify_signup_otp(payload: VerifySignupOtpRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    entered = payload.otp.strip()
    otp_ref = rtdb.reference(pending_path(uid, "otp"))
    record = otp_ref.get()

    if not record:
        raise HTTPException(status_code=400, detail="No active code found. Please request a new one.")
    if int(time.time()) > int(record.get("expiresAt", 0)):
        otp_ref.delete()
        raise HTTPException(status_code=400, detail="Code expired. Please request a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        otp_ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new code.")

    if not secrets.compare_digest(entered, str(record.get("otp", ""))):
        otp_ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="That code is not correct.")

    now = int(time.time())
    rtdb.reference(pending_path(uid, "verified")).set({
        "recoveryEmail": record.get("recoveryEmail", ""),
        "verifiedAt": now,
        "expiresAt": now + SIGNUP_VERIFIED_TTL_SECONDS,
    })
    otp_ref.delete()

    return {"status": "verified", "expiresInSeconds": SIGNUP_VERIFIED_TTL_SECONDS}


@router.post("/api/auth/send-login-otp")
def send_login_otp(user=Depends(verify_caller)):
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="User profile not found.")

    recovery_email = (profile.get("recoveryEmail") or "").strip().lower()
    eyemail_addr = profile.get("email", "")
    user_name = profile.get("name", "User")

    if not recovery_email or "@" not in recovery_email:
        raise HTTPException(status_code=400, detail="No recovery email linked to this account.")

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = int(time.time()) + OTP_EXPIRY_SECONDS

    # Save OTP in Realtime Database
    rtdb.reference(under_user(uid, "otp/login")).set({
        "otp": otp_code,
        "expiresAt": expires_at,
        "attempts": 0
    })

    body = (
        f"Hi {user_name},\n\n"
        f"Your Eyemail login verification code for {eyemail_addr} is:\n\n"
        f"{otp_code}\n\n"
        f"This code expires in 5 minutes. Never share this OTP with anyone.\n\n"
        f"— Eyemail Security Team"
    )
    send_via_brevo("Eyemail Security", f"security@{DOMAIN_NAME}", recovery_email, f"{otp_code} is your Eyemail Login OTP", body)

    return {
        "status": "otp_sent",
        "maskedRecoveryEmail": mask_email(recovery_email),
        "expiresInSeconds": OTP_EXPIRY_SECONDS
    }


@router.post("/api/auth/verify-login-otp")
def verify_login_otp(payload: VerifyLoginOtpRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    entered_otp = payload.otp.strip()
    otp_ref = rtdb.reference(under_user(uid, "otp/login"))
    record = otp_ref.get()

    if not record:
        raise HTTPException(status_code=400, detail="No active OTP found. Please request a new OTP.")

    if int(time.time()) > int(record.get("expiresAt", 0)):
        otp_ref.delete()
        raise HTTPException(status_code=400, detail="OTP has expired. Please request a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        otp_ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong attempts. Request a new OTP.")

    if not secrets.compare_digest(entered_otp, str(record.get("otp", ""))):
        otp_ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="Invalid OTP code. Please try again.")

    otp_ref.delete()
    rtdb.reference(own_path(uid, "profile/lastLoginAt")).set(datetime.now(timezone.utc).isoformat())
    _log_activity(uid, "signIn", "")
    return {"status": "verified"}


@router.post("/api/auth/send-recovery-otp")
def send_recovery_otp(payload: RecoveryEmailRequest, user=Depends(verify_caller)):
    """Mail a code to the new recovery address before we believe it."""
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Mailbox not found.")

    new_email = payload.recovery_email.strip().lower()
    if new_email == (profile.get("recoveryEmail") or "").strip().lower():
        raise HTTPException(status_code=400, detail="That is already your recovery email.")

    take_slot(usage_path(uid, "limits/recovery"), max_count=3, window_seconds=3600)

    now = int(time.time())
    code = f"{secrets.randbelow(900000) + 100000}"
    rtdb.reference(under_user(uid, "otp/recovery")).set({
        "otp": code, "recoveryEmail": new_email,
        "expiresAt": now + SIGNUP_OTP_EXPIRY_SECONDS, "attempts": 0,
    })

    body = (
        f"Confirm this address for your Eyemail account.\n\n"
        f"Your code is:\n\n{code}\n\n"
        f"It expires in 10 minutes. If you did not ask for this, ignore this mail.\n\n"
        f"— Team Eyemail"
    )
    send_via_brevo("Eyemail", f"security@{DOMAIN_NAME}", new_email,
                   f"{code} is your Eyemail confirmation code", body)

    return {"status": "otp_sent", "maskedRecoveryEmail": mask_email(new_email),
            "expiresInSeconds": SIGNUP_OTP_EXPIRY_SECONDS}


@router.post("/api/auth/verify-recovery-otp")
def verify_recovery_otp(payload: OtpOnlyRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    ref = rtdb.reference(under_user(uid, "otp/recovery"))
    record = ref.get() or {}
    if not record:
        raise HTTPException(status_code=400, detail="Ask for a code first.")
    if int(time.time()) > int(record.get("expiresAt", 0)):
        ref.delete()
        raise HTTPException(status_code=400, detail="That code has expired. Ask for a new one.")

    attempts = int(record.get("attempts", 0))
    if attempts >= 5:
        ref.delete()
        raise HTTPException(status_code=429, detail="Too many wrong codes. Ask for a new one.")

    if not secrets.compare_digest(str(payload.otp).strip(), str(record.get("otp", ""))):
        ref.update({"attempts": attempts + 1})
        raise HTTPException(status_code=400, detail="That code is not correct.")

    new_email = record.get("recoveryEmail")
    rtdb.reference(f"users/{user_node(uid)}").update({
        "recoveryEmail": new_email,
        "recoveryVerified": True,
    })
    ref.delete()
    return {"status": "updated", "recoveryEmail": new_email}


@router.post("/api/auth/sign-out-all")
def sign_out_all(user=Depends(verify_caller)):
    """Revoke every refresh token; each device must sign in again."""
    uid = user["uid"]
    try:
        auth.revoke_refresh_tokens(uid)
    except Exception:
        raise HTTPException(status_code=500, detail="Could not end the other sessions.")

    # The phones must stop buzzing too, or "signed out everywhere" is only half true.
    try:
        held = push_load(uid)
        push_save(uid, {"web": {}, "fcm": {}, "last": held.get("last") or {}})
    except Exception:
        pass

    return {"status": "signed_out_all"}


@router.post("/api/auth/delete-account")
def delete_account(user=Depends(verify_caller)):
    """Remove the mailbox, its mail, its address and the login. Not reversible."""
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Mailbox not found.")

    username = (profile.get("username") or profile.get("email", "").split("@")[0] or "").lower()

    deleted = 0
    try:
        coll = fs_db.collection("users").document(uid).collection("emails")
        for doc in coll.stream():
            doc.reference.delete()
            deleted += 1
    except Exception as error:
        print(f"[account] mail delete failed uid={uid} {error}", flush=True)
        raise HTTPException(status_code=500, detail="Mail could not be deleted. Nothing was removed.")

    try:
        auth.delete_user(uid)
    except auth.UserNotFoundError:
        pass
    except Exception:
        raise HTTPException(status_code=500, detail="The login could not be removed.")

    released = _release_account_extras(uid)
    addresses_released = _address_index_release(uid)
    _mcp_oauth_purge(uid)

    if username:
        rtdb.reference(f"usernames/{rtdb_safe_key(username)}").delete()
    rtdb.reference(f"users/{user_node(uid)}").delete()
    # The account exists now, so nothing about the signup is needed any more.
    rtdb.reference(f"pending/{user_node(uid)}").delete()
    try:
        push_save(uid, {"web": {}, "fcm": {}, "last": {}})
    except Exception:
        pass

    return {
        "status": "deleted",
        "messages": deleted,
        "tokensReleased": released["tokens"],
        "domainsReleased": released["domains"],
        "addressesReleased": addresses_released,
    }


@router.post("/api/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest):
    raw = payload.eyemail.strip().lower()
    username = raw.split("@")[0] if "@" in raw else raw
    eyemail_address = f"{username}@{DOMAIN_NAME}"
    safe_user = rtdb_safe_key(username)

    # Answering "no such account" would let a stranger test addresses one by one.
    # The answer is the same whether the address exists or not.
    uid = resolve_uid(rtdb.reference(f"usernames/{safe_user}").get())
    if not uid:
        return {
            "status": "sent",
            "maskedRecoveryEmail": "",
            "detail": f"If {eyemail_address} exists, a reset link has been sent to its recovery email.",
        }

    take_slot(usage_path(uid, "limits/forgot"), max_count=3, window_seconds=3600)

    profile = read_profile(uid)
    recovery_email = (profile.get("recoveryEmail") or "").strip().lower()

    if not recovery_email or "@" not in recovery_email:
        raise HTTPException(status_code=400, detail="No recovery email linked to this account.")

    # The link points at our own page, so the password a person chooses can be checked
    # against the company's rules before Firebase is told about it.
    token = secrets.token_urlsafe(32)
    own_ref(uid, "resetToken").set({
        "hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "at": datetime.now(timezone.utc).isoformat(),
        "tries": 0,
        "company": str(profile.get("orgDomain") or ""),
    })
    reset_link = f"{CONNECTOR_BASE_URL}/auth/personal/reset.html?t={token}"

    body = (
        f"Hi {profile.get('name', username)},\n\n"
        f"Click the secure link below to reset your password for {eyemail_address}:\n"
        f"{reset_link}\n\n"
        f"If you did not request this, please ignore this email.\n\n"
        f"— Eyemail Security Team"
    )
    send_via_brevo("Eyemail Security", f"security@{DOMAIN_NAME}", recovery_email, f"Reset password for {eyemail_address}", body)

    return {"status": "sent", "maskedRecoveryEmail": mask_email(recovery_email)}


@router.post("/api/auth/reset-password")
def reset_password_with_token(payload: ResetRequest):
    """Set a new password from our own page, checked against the company's rules.

    This is the one road a password takes, so the rules a company sets are the rules that
    actually apply, instead of advice a page happens to follow.
    """
    token = (payload.token or "").strip()
    password = payload.password or ""
    if not token:
        raise HTTPException(status_code=400, detail="That link is not complete.")

    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    found_uid = None
    found_ref = None
    # Find the record that holds this token. Tokens are random, so this walks the accounts
    # of the two trees only, and stops at the first match.
    candidates = []
    try:
        personal_tree = rtdb.reference("personal").get() or {}
        if isinstance(personal_tree, dict):
            candidates.extend(personal_tree.keys())
    except Exception:
        pass
    try:
        unclaimed = rtdb.reference("business/unclaimed/accounts").get() or {}
        if isinstance(unclaimed, dict):
            candidates.extend([f"business/unclaimed/accounts/{k}" for k in unclaimed.keys()])
    except Exception:
        pass

    for name in candidates:
        base = f"personal/{name}" if not str(name).startswith("business/") else str(name)
        stored = rtdb.reference(f"{base}/resetToken").get()
        if isinstance(stored, dict) and stored.get("hash") == digest:
            tail = str(name).split("/")[-1]
            found_uid = tail.replace(",", ".")
            found_ref = f"{base}/resetToken"
            stored_at = stored
            break

    if not found_ref:
        raise HTTPException(status_code=400, detail="That link has expired or was already used.")

    try:
        when = datetime.fromisoformat(str(stored_at.get("at")).replace("Z", "+00:00"))
    except Exception:
        when = datetime.now(timezone.utc)
    if (datetime.now(timezone.utc) - when).total_seconds() > 3600:
        rtdb.reference(found_ref).delete()
        raise HTTPException(status_code=400, detail="That link has expired. Ask for another.")

    profile = read_profile(found_uid) or {}
    company = str(stored_at.get("company") or profile.get("orgDomain") or "")
    if not company:
        # The record may not carry the domain yet. Find the company that lists this person.
        try:
            orgs = rtdb.reference("orgs").get() or {}
            if isinstance(orgs, dict):
                for name, org in orgs.items():
                    members = (org or {}).get("members") if isinstance(org, dict) else None
                    if isinstance(members, dict) and rtdb_safe_key(found_uid) in members:
                        company = str(org.get("domain") or name.replace(",", "."))
                        break
        except Exception:
            pass
    rules = (_org_ref(company, "security").get() if company else {}) or {}
    if isinstance(rules, dict) and rules:
        minimum = int(rules.get("minLength", 8) or 8)
        if len(password) < minimum:
            raise HTTPException(status_code=400, detail=f"The company asks for at least {minimum} characters.")
        if rules.get("needNumber") and not re.search(r"\d", password):
            raise HTTPException(status_code=400, detail="The company asks for a number in the password.")
        if rules.get("needSymbol") and not re.search(r"[^A-Za-z0-9]", password):
            raise HTTPException(status_code=400, detail="The company asks for a symbol in the password.")

    if len(password) < 6:
        raise HTTPException(status_code=400, detail="A password needs at least six characters.")

    try:
        auth.update_user(found_uid, password=password)
    except Exception as error:
        print(f"[reset] could not set the password for {found_uid}: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The password could not be set just now.")

    rtdb.reference(found_ref).delete()
    return {"status": "ok", "address": found_uid}


@router.post("/api/auth/signin-code")
def send_signin_code(payload: SignInCodeRequest):
    """A six digit code, mailed to the recovery address, when the company asks for one.

    The person has already proved the password. This proves the second thing: that the
    person reading the mailbox is the person who owns the recovery address.
    """
    address = (payload.address or "").strip().lower()
    if "@" not in address:
        raise HTTPException(status_code=400, detail="That is not an address.")
    profile = read_profile(address) or {}
    company = str(profile.get("orgDomain") or "")
    policy = (_org_ref(company, "security").get() if company else {}) or {}
    if not isinstance(policy, dict) or not policy.get("requireCode"):
        return {"required": False}

    recovery = str(profile.get("recoveryEmail") or "").strip().lower()
    if "@" not in recovery:
        raise HTTPException(status_code=400,
                            detail="Your company asks for a code, but no recovery address is set. Ask the owner.")

    take_slot(own_path(address, "limits/signinCode"), max_count=5, window_seconds=3600)
    code = f"{secrets.randbelow(900000) + 100000}"
    own_ref(address, "signInCode").set({
        "hash": hashlib.sha256(code.encode("utf-8")).hexdigest(),
        "at": datetime.now(timezone.utc).isoformat(),
        "tries": 0,
    })
    masked = recovery[0] + "***" + recovery[recovery.find("@"):]
    try:
        send_via_brevo(
            "Eyemail", f"no-reply@{DOMAIN_NAME}", recovery,
            "Your Eyemail sign in code",
            f"Your code is {code}.\n\nIt works for ten minutes, and once.\n\n"
            "If you did not try to sign in, change your password now.",
        )
    except Exception as error:
        print(f"[signin] could not mail the code: {error}", flush=True)
        raise HTTPException(status_code=503, detail="The code could not be sent just now. Try again.")
    return {"required": True, "sentTo": masked}


@router.post("/api/auth/signin-verify")
def verify_signin_code(payload: SignInVerifyRequest):
    address = (payload.address or "").strip().lower()
    code = (payload.code or "").strip()
    stored = own_ref(address, "signInCode").get() or {}
    if not isinstance(stored, dict) or not stored.get("hash"):
        raise HTTPException(status_code=400, detail="Ask for a new code.")
    try:
        when = datetime.fromisoformat(str(stored.get("at")).replace("Z", "+00:00"))
    except Exception:
        when = datetime.now(timezone.utc)
    if (datetime.now(timezone.utc) - when).total_seconds() > 600:
        own_ref(address, "signInCode").delete()
        raise HTTPException(status_code=400, detail="That code has expired. Ask for a new one.")
    tries = int(stored.get("tries", 0) or 0) + 1
    if tries > 6:
        own_ref(address, "signInCode").delete()
        raise HTTPException(status_code=429, detail="Too many tries. Ask for a new code.")
    own_ref(address, "signInCode/tries").set(tries)
    if hashlib.sha256(code.encode("utf-8")).hexdigest() != stored.get("hash"):
        raise HTTPException(status_code=400, detail="That code is not right.")
    own_ref(address, "signInCode").delete()
    return {"status": "ok"}


def _alias_rows(uid: str) -> list:
    """The extra addresses this account added, kept beside the mailbox in Firestore."""
    try:
        return [
            (doc.to_dict() or {})
            for doc in fs_db.collection("users").document(uid).collection("aliases").stream()
        ]
    except Exception as error:
        print(f"[addresses] list failed for {uid}: {error}", flush=True)
        return []


@router.get("/api/addresses")
def list_addresses(user=Depends(verify_caller)):
    """Every address this account can send as and receive on."""
    uid = user["uid"]
    rows = []
    for item in _alias_rows(uid):
        if item.get("address"):
            rows.append({
                "address": item["address"],
                "kind": item.get("kind", "mailbox"),
                "domain": item.get("domain", ""),
            })
    profile = mailbox_profile(uid, str(user.get("kind") or "personal"))
    main_address = str(profile.get("email") or "").lower()
    if main_address and not any(r["address"] == main_address for r in rows):
        rows.insert(0, {"address": main_address, "kind": "mailbox", "domain": DOMAIN_NAME})
    rows.sort(key=lambda r: (r["kind"] != "mailbox", r["address"]))
    return {"addresses": rows}


@router.post("/api/addresses/add")
def add_address(payload: AddressRequest, user=Depends(verify_caller)):
    """An address on a domain this account has verified, or an alias on our own domain."""
    uid = user["uid"]
    address = payload.address.strip().lower()
    if not re.match(r"^[a-z0-9._+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$", address):
        raise HTTPException(status_code=400, detail="That is not a complete address.")
    _local, _, domain = address.partition("@")

    profile = read_profile(uid)
    account_kind = str((read_profile(uid)).get("accountType") or "personal").lower()
    own_domain = domain == DOMAIN_NAME
    if account_kind != "business" and not own_domain:
        raise HTTPException(
            status_code=403,
            detail="A personal mailbox holds addresses on eyemail.in only.",
        )
    verified = False
    if not own_domain:
        record = own_ref(uid, f"domains/{rtdb_safe_key(domain)}").get()
        verified = bool(isinstance(record, dict) and record.get("verified"))

    if not own_domain and not verified:
        raise HTTPException(
            status_code=400,
            detail="Add and verify that domain first, then an address on it.",
        )

    existing = _address_index_get(address)
    if existing and existing != uid:
        raise HTTPException(status_code=409, detail="That address is already taken.")

    main_address = str(profile.get("email") or "").lower()
    kind = "mailbox" if address == main_address else "alias"

    _address_index_set(address, uid, kind=kind, domain=domain)
    fs_db.collection("users").document(uid).collection("aliases") \
        .document(_safe_address(address)).set({
            "address": address,
            "kind": kind,
            "domain": domain,
            "createdAt": datetime.now(timezone.utc).isoformat(),
        })
    return {"status": "added", "address": address, "kind": kind}


@router.post("/api/addresses/remove")
def remove_address(payload: AddressRequest, user=Depends(verify_caller)):
    """Give one address back. The main address cannot be removed, only the account."""
    uid = user["uid"]
    address = payload.address.strip().lower()
    profile = read_profile(uid)
    if address == str(profile.get("email") or "").lower():
        raise HTTPException(status_code=400, detail="That is the address you sign in with.")
    if _address_index_get(address) != uid:
        raise HTTPException(status_code=404, detail="That address is not on this account.")
    fs_db.collection("addresses").document(_safe_address(address)).delete()
    fs_db.collection("users").document(uid).collection("aliases") \
        .document(_safe_address(address)).delete()
    return {"status": "removed", "address": address}


@router.post("/api/push/fcm-subscribe")
def fcm_subscribe(payload: FcmTokenRequest, user=Depends(verify_caller)):
    token = payload.token.strip()
    if not token:
        raise HTTPException(status_code=400, detail="No token was sent.")
    key = hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
    held = push_load(user["uid"])
    held["fcm"][key] = token
    push_save(user["uid"], held)
    return {"status": "subscribed"}


@router.get("/api/push/last-status")
def push_last_status(user=Depends(verify_caller)):
    """What happened the last time real mail arrived, for this account."""
    held = push_load(user["uid"])
    record = held["last"]
    phones = held["fcm"]
    if not isinstance(record, dict):
        record = {}
    return {
        "at": record.get("at", ""),
        "subject": record.get("subject", ""),
        "fcmSent": record.get("fcmSent", 0),
        "fcmError": record.get("fcmError", ""),
        "phones": len(phones) if isinstance(phones, dict) else 0,
    }


@router.post("/api/push/fcm-test")
def fcm_test(user=Depends(verify_caller)):
    """Send one notification to the caller's own phones, and say exactly what happened."""
    if messaging is None:
        return {"tokens": 0, "sent": 0, "error": "This server has no messaging library."}
    tokens = push_load(user["uid"])["fcm"]
    if not isinstance(tokens, dict) or not tokens:
        return {"tokens": 0, "sent": 0, "error": "No phone registered for this account."}

    sent = 0
    error = ""
    for key, token in list(tokens.items()):
        if not isinstance(token, str) or not token:
            continue
        try:
            messaging.send(
                messaging.Message(
                    token=token,
                    notification=messaging.Notification(
                        title="Eyemail test",
                        body="If you can read this, push works on this phone.",
                    ),
                    data={
                        "title": "Eyemail test",
                        "body": "If you can read this, push works on this phone.",
                    },
                    android=messaging.AndroidConfig(
                        priority="high",
                        ttl=86400,
                        collapse_key="eyemail_mail",
                        notification=messaging.AndroidNotification(
                            channel_id="eyemail_mail",
                            icon="ic_stat_mail",
                            tag="eyemail_mail",
                        ),
                    ),
                )
            )
            sent += 1
        except Exception as exc:
            error = str(exc)[:300]
    return {"tokens": len(tokens), "sent": sent, "error": error}


@router.post("/api/push/fcm-unsubscribe")
def fcm_unsubscribe(payload: FcmTokenRequest, user=Depends(verify_caller)):
    key = hashlib.sha256(payload.token.strip().encode("utf-8")).hexdigest()[:24]
    held = push_load(user["uid"])
    held["fcm"].pop(key, None)
    push_save(user["uid"], held)
    return {"status": "unsubscribed"}


@router.get("/api/push/public-key")
def push_public_key():
    """The browser needs this to subscribe. It is public by design."""
    if not push_enabled():
        raise HTTPException(status_code=503, detail="Push is not configured on the server yet.")
    return {"key": VAPID_PUBLIC_KEY}


@router.post("/api/push/subscribe")
def push_subscribe(payload: PushSubscriptionRequest, user=Depends(verify_caller)):
    if not push_enabled():
        raise HTTPException(status_code=503, detail="Push is not configured on the server yet.")
    if not payload.endpoint.startswith("https://"):
        raise HTTPException(status_code=400, detail="That subscription does not look right.")
    key = hashlib.sha256(payload.endpoint.encode("utf-8")).hexdigest()[:24]
    held = push_load(user["uid"])
    held["web"][key] = {"endpoint": payload.endpoint, "p256dh": payload.p256dh, "auth": payload.auth}
    push_save(user["uid"], held)
    return {"status": "subscribed"}


@router.post("/api/push/unsubscribe")
def push_unsubscribe(payload: PushSubscriptionRequest, user=Depends(verify_caller)):
    key = hashlib.sha256(payload.endpoint.encode("utf-8")).hexdigest()[:24]
    held = push_load(user["uid"])
    held["web"].pop(key, None)
    push_save(user["uid"], held)
    return {"status": "unsubscribed"}


@router.get("/.well-known/oauth-protected-resource")
def oauth_protected_resource():
    resource, _server = mcp_oauth.documents(_oauth_base())
    return resource


@router.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server():
    _resource, server = mcp_oauth.documents(_oauth_base())
    return server


@router.get("/api/contacts")
def contacts_list(user=Depends(verify_caller)):
    """Every address this account has saved, newest name first."""
    uid = user["uid"]
    rows = []
    try:
        for doc in fs_db.collection("users").document(uid).collection("contacts").stream():
            item = doc.to_dict() or {}
            if item.get("email"):
                rows.append({"email": item.get("email"), "name": item.get("name", "")})
    except Exception as error:
        print(f"[contacts] read failed for {uid}: {error}", flush=True)
    rows.sort(key=lambda r: str(r["name"] or r["email"]).lower())
    return {"contacts": rows}


@router.post("/api/contacts")
def contacts_save(payload: ContactRequest, user=Depends(verify_caller)):
    """Remember one address. Sending to it again only updates the name."""
    uid = user["uid"]
    email = str(payload.email or "").strip().lower()
    if "@" not in email or len(email) > 254:
        raise HTTPException(status_code=400, detail="That is not a complete address.")
    name = str(payload.name or "").strip()[:80] or email.split("@")[0].replace(".", " ").replace("_", " ")
    fs_db.collection("users").document(uid).collection("contacts") \
        .document(_contact_key(email)).set({
            "email": email,
            "name": name,
            "savedAt": datetime.now(timezone.utc).isoformat(),
        })
    return {"status": "saved", "email": email, "name": name}

