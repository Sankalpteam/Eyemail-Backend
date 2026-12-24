"""The routes of one side. Shared helpers come from core; nothing here is imported by
the other side, so a change on one side cannot break the other."""

from fastapi import APIRouter

from shared.core import *  # noqa: F401,F403  the shared helpers and settings

router = APIRouter()

@router.post("/api/domains/add")
def add_business_domain(payload: AddBusinessDomainRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    profile = read_profile(uid)
    if str(profile.get("accountType") or "personal").lower() != "business":
        raise HTTPException(
            status_code=403,
            detail="A personal mailbox has no domain. Make a business mailbox for that.",
        )
    domain = payload.domain.strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain) or domain == DOMAIN_NAME:
        raise HTTPException(status_code=400, detail="Enter a valid custom domain (e.g. yourcompany.in)")

    safe_dom = rtdb_safe_key(domain)
    dom_ref = rtdb.reference(f"domains/{safe_dom}")
    existing_pointer = dom_ref.get()
    if existing_pointer is not None:
        owner = str((existing_pointer or {}).get("ownerUid") or "") if isinstance(existing_pointer, dict) else ""
        if owner and owner != uid:
            raise HTTPException(status_code=409, detail="This domain is registered to another account.")
        # The same person asking again: finish the job rather than refuse. This is what a
        # claim made before the records moved looks like from here.

    verify_token = f"eyemail-verify={secrets.token_hex(8)}"
    now_iso = datetime.now(timezone.utc).isoformat()

    if ses.provider() == "ses":
        # Amazon makes the domain an identity, and answers with the records the owner adds.
        try:
            dns_records = ses.create_identity(domain)
        except Exception as error:
            print(f"[domains] amazon identity failed domain={domain} {error}", flush=True)
            raise HTTPException(
                status_code=502,
                detail="Amazon could not take this domain just now. Try again in a minute.",
            )
        dns_records.append({"type": "TXT", "host": "@", "value": verify_token, "status": "pending"})
    else:
        dns_records = [
            {"type": "TXT", "host": "@", "value": verify_token, "status": "pending"},
            {"type": "MX", "host": "@", "value": "route1.mx.cloudflare.net", "priority": 10, "status": "pending"},
            {"type": "TXT", "host": "@", "value": "v=spf1 include:spf.brevo.com ~all", "status": "pending"},
        ]

    domain_record = {
        "domain": domain,
        "ownerUid": uid,
        "verified": False,
        "createdAt": now_iso,
        "provider": ses.provider(),
        "dnsRecords": dns_records,
    }
    # The record itself lives inside the person's own node, one place.
    own_ref(uid, f"domains/{safe_dom}").set(domain_record)
    # The top level keeps one line: which person owns this domain. A pointer, not a copy.
    dom_ref.set({"ownerUid": uid})
    # The company, and its one space, is made the moment it has a domain.
    _org_ensure(domain, uid)
    rtdb.reference(f"users/{user_node(uid)}/orgDomain").set(domain)
    current = read_profile(uid)
    if current:
        current["orgDomain"] = domain
        current["panelDomain"] = domain
        write_profile(uid, current)

    return {"status": "added", "domainInfo": domain_record}


@router.post("/api/orgs/members")
def org_add_member(payload: OrgMemberRequest, user=Depends(verify_caller)):
    """The owner adds a person. The person sets their own password, and the owner never sees it."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has members.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add a person.")

    # A business mailbox is never free, and this is checked every single time an address is
    # made, not only at sign up, so a lapsed plan stops new mailboxes the same day.
    plan = str(org.get("plan") or "").strip().lower()
    if plan not in ("basic", "business"):
        raise HTTPException(
            status_code=402,
            detail="Buy a plan first. No mailbox can be made on this domain until the plan is paid.",
        )
    domain = str(org.get("domain") or "").lower()
    address = (payload.address or "").strip().lower()
    if "@" not in address:
        address = f"{address}@{domain}"
    if not address.endswith("@" + domain):
        raise HTTPException(status_code=400, detail=f"An address on {domain}, please.")
    local = address.split("@")[0]
    if not re.match(r"^[a-z0-9][a-z0-9._-]{1,29}$", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots, dashes.")
    if _address_index_get(address):
        raise HTTPException(status_code=409, detail="That address is already taken.")

    storage = org.get("storage") or {}
    seats = len([m for m in (org.get("members") or {}).values() if isinstance(m, dict)])
    if seats >= int(org.get("seatsAllowed") or 50):
        raise HTTPException(status_code=403, detail="No room for another person on this plan.")

    # A password nobody knows: the person sets their own from the code we mail.
    throwaway = secrets.token_urlsafe(24)
    try:
        auth.create_user(
            uid=address,
            email=address,
            password=throwaway,
            display_name=local,
            email_verified=True,
        )
    except auth.EmailAlreadyExistsError:
        raise HTTPException(status_code=409, detail="That address already has a login.")
    except Exception:
        raise HTTPException(status_code=500, detail="Could not make that login.")

    now_iso = datetime.now(timezone.utc).isoformat()
    write_profile(address, {
        "name": local,
        "email": address,
        "accountType": "business",
        "plan": str(org.get("plan") or "pending"),
        "orgDomain": domain,
        "recoveryEmail": "",
        "recoveryVerified": False,
        "storageUsedBytes": 0,
        "storageLimitBytes": int(storage.get("limitBytes") or 0),
        "createdAt": now_iso,
    })
    _address_index_set(address, address, "mailbox", domain)
    _org_ref(domain, f"members/{rtdb_safe_key(address)}").set({
        "address": address,
        "role": "employee",
        "status": "invited",
        "usedBytes": 0,
        "addedAt": now_iso,
        "addedBy": uid,
    })

    # The way in: the ordinary reset link, so the person chooses a password we never see.
    try:
        code = f"{secrets.randbelow(900000) + 100000}"
        rtdb.reference(f"pending/{user_node(address)}").set({
            "code": code,
            "createdAt": now_iso,
            "kind": "set-password",
        })
        body = (
            f"Hello,\n\n{uid} has made you a mailbox: {address}\n\n"
            f"Your code is {code}. Open eyemail.in, press Sign in, then Forgot password, "
            f"and use this code to choose your own password.\n\n"
            f"Nobody else knows your password, not even the person who added you.\n"
        )
        send_via_brevo("Eyemail", f"no-reply@{DOMAIN_NAME}", address, "Your Eyemail mailbox", body)
    except Exception as error:
        print(f"[org] invite mail failed for {address}: {error}", flush=True)

    return {"status": "added", "address": address}


@router.get("/api/orgs/members")
def org_list_members(user=Depends(verify_caller)):
    """The people on this company, as the owner sees them. No password is anywhere here."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has members.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see the people.")
    rows = []
    for key, member in (org.get("members") or {}).items():
        if not isinstance(member, dict):
            continue
        rows.append({
            "address": str(member.get("address") or key.replace(",", ".")),
            "role": str(member.get("role") or "employee"),
            "status": str(member.get("status") or "invited"),
            "usedBytes": int(member.get("usedBytes") or 0),
            "addedAt": str(member.get("addedAt") or ""),
        })
    rows.sort(key=lambda r: r["address"])
    return {"domain": str(org.get("domain") or ""), "members": rows, "total": len(rows)}


@router.post("/api/orgs/members/{address}/state")
def org_set_member_state(address: str, payload: MemberStateRequest, user=Depends(verify_caller)):
    """Stop a mailbox, or let it work again, without deleting anything.

    A suspended mailbox keeps its mail and its address; it just cannot send, and its owner
    sees it as suspended. Nothing here reads a single mail.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change a mailbox.")
    address = (address or "").strip().lower()
    if address == uid:
        raise HTTPException(status_code=400, detail="The owner cannot suspend themselves.")
    domain = str(org.get("domain") or "")
    key = rtdb_safe_key(address)
    member = _org_ref(domain, f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    changed = {}

    # Two directions, each on its own. A whole-mailbox switch turns both off at once.
    wanted = (payload.state or "").strip().lower()
    if wanted in ("suspended", "active"):
        on = wanted == "active"
        changed["incoming"] = on
        changed["outgoing"] = on
        changed["status"] = wanted
    if payload.incoming is not None:
        changed["incoming"] = bool(payload.incoming)
    if payload.outgoing is not None:
        changed["outgoing"] = bool(payload.outgoing)
    if not changed:
        raise HTTPException(status_code=400, detail="Say suspended, active, incoming or outgoing.")

    # A mailbox with either direction off is not simply active, so the word follows the facts.
    if "status" not in changed:
        still_on = changed.get("incoming", record.get("incoming", True)) or changed.get("outgoing", record.get("outgoing", True))
        changed["status"] = "active" if still_on else "suspended"

    for field, value in changed.items():
        _org_ref(domain, f"members/{key}/{field}").set(value)
        record[field] = value
    write_profile(address, record)
    return {"address": address, **changed}


@router.post("/api/orgs/members/{address}/reset")
def org_send_password_reset(address: str, user=Depends(verify_caller)):
    """Send the person a link to set their own password.

    The owner asks; the link goes to the person, never to the owner, so a password still
    cannot be known by anyone but its owner.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can send a reset.")
    address = (address or "").strip().lower()
    if "@" not in address:
        raise HTTPException(status_code=400, detail="That is not an address.")
    key = rtdb_safe_key(address)
    member = _org_ref(str(org.get("domain")), f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    try:
        link = auth.generate_password_reset_link(address)
    except Exception:
        raise HTTPException(status_code=404, detail="That address has no login to reset.")

    sent = False
    try:
        send_via_brevo(
            "Eyemail",
            f"no-reply@{DOMAIN_NAME}",
            address,
            "Set your Eyemail password",
            "Someone who runs your company's mail asked us to send you this.\n\n"
            "Open this to choose a new password:\n\n"
            f"{link}\n\n"
            "If you did not expect this, you can ignore it. Nothing changes until you set one.",
        )
        sent = True
    except Exception as error:
        print(f"[reset] could not mail {address}: {error}", flush=True)

    if not sent:
        raise HTTPException(status_code=503, detail="The mail could not be sent just now. Try again.")
    return {"status": "sent", "address": address}


@router.delete("/api/orgs/members/{address}")
def org_remove_member(address: str, user=Depends(verify_caller)):
    """Take a person out: the login stops, the address is freed, the mail goes with them."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove a person.")
    address = (address or "").strip().lower()
    if address == uid:
        raise HTTPException(status_code=400, detail="The owner cannot remove themselves.")

    key = rtdb_safe_key(address)
    member = _org_ref(str(org.get("domain")), f"members/{key}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    profile = rtdb.reference(f"users/{user_node(address)}").get() or {}
    try:
        for doc in fs_db.collection("users").document(address).collection("emails").stream():
            doc.reference.delete()
    except Exception as error:
        print(f"[org] could not clear mail for {address}: {error}", flush=True)
    try:
        auth.delete_user(address)
    except auth.UserNotFoundError:
        pass
    except Exception:
        pass
    _address_index_release(address)
    _mcp_oauth_purge(address)
    rtdb.reference(f"users/{user_node(address)}").delete()
    _org_ref(str(org.get("domain")), f"members/{key}").delete()
    return {"status": "removed", "address": address, "had": bool(profile)}


@router.post("/api/admin/signup")
def admin_signup(payload: AdminSignupRequest):
    """Make a panel account for a domain. No mailbox is created, and no address is handed out.

    The login is admin@<domain>, which nobody types and nobody sees: the panel sign in asks
    for the domain and the password, and this is what it maps to.
    """
    domain = (payload.domain or "").strip().lower()
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", domain) or domain == DOMAIN_NAME:
        raise HTTPException(status_code=400, detail="Enter a valid domain (for example yourcompany.in)")
    if len(payload.password or "") < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters.")

    uid = f"admin@{domain}"
    if read_profile(uid):
        raise HTTPException(status_code=409, detail="This domain already has a panel account. Sign in instead.")
    try:
        auth.get_user(uid)
        raise HTTPException(status_code=409, detail="This domain already has a panel account. Sign in instead.")
    except auth.UserNotFoundError:
        pass
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Could not check that domain.")

    try:
        auth.create_user(
            uid=uid,
            email=uid,
            password=payload.password,
            display_name=(payload.name or domain)[:60],
            email_verified=True,
        )
    except Exception:
        raise HTTPException(status_code=500, detail="Could not create the panel account.")

    now_iso = datetime.now(timezone.utc).isoformat()
    rtdb.reference(f"users/{user_node(uid)}").set({
        "name": (payload.name or domain).strip()[:60],
        "email": uid,
        "recoveryEmail": str(payload.recovery_email or "").lower(),
        "recoveryVerified": False,
        "accountType": "business",
        "admin": True,
        "panelDomain": domain,
        "orgDomain": domain,
        "plan": "pending",
        "storageUsedBytes": 0,
        "storageLimitBytes": plan_storage_bytes("basic"),
        "createdAt": now_iso,
    })
    # The domain is claimed, unverified, so the panel has something to show and the sweep
    # gives it back if nobody proves it.
    saved = rtdb.reference(f"domains/{rtdb_safe_key(domain)}").get()
    if saved is None:
        rtdb.reference(f"domains/{rtdb_safe_key(domain)}").set({"ownerUid": uid})
    _org_ensure(domain, uid)
    return {"status": "created", "domain": domain}


@router.post("/api/admin/enable")
def admin_enable(user=Depends(verify_caller)):
    """Turn the panel on for the account that is already signed in.

    No second login is made and no mailbox is touched: the person signs in with their own
    address, and this adds one line to their profile. The domain comes later, inside the panel.
    """
    uid = user["uid"]
    profile = read_profile(uid)
    if not profile:
        raise HTTPException(status_code=404, detail="Sign in with an Eyemail account first.")
    profile.update({
        "admin": True,
        "accountType": "business",
        "panelSince": datetime.now(timezone.utc).isoformat(),
    })
    # A panel account is a business record. Until it owns a domain it waits under
    # business/unclaimed, and it is taken out of the personal tree in the same breath.
    rtdb.reference(panel_path(uid)).child("profile").set(profile)
    personal_node = f"personal/{_safe_address(uid)}"
    if rtdb.reference(personal_node).get() is not None:
        rtdb.reference(personal_node).delete()
    door_ref(uid).set({
        "email": str(uid).lower(),
        "tree": "business",
        "domain": "",
    })
    # An address on our own domain is a platform admin; one on a customer domain owns it.
    if domain_of(uid) and domain_of(uid) != DOMAIN_NAME:
        rtdb.reference(f"business/{rtdb_safe_key(domain_of(uid))}/owner").update({
            "uid": uid,
            "email": uid,
            "since": profile["panelSince"],
        })
    return {"status": "enabled", "address": uid, "tree": "business"}


@router.get("/api/admin/whoami")
def admin_whoami(user=Depends(verify_caller)):
    """Whether this account may see the admin door. Says no rather than failing loudly."""
    try:
        scope = _admin_scope(user)
        return {"admin": True, "kind": scope["kind"], "domain": scope["domain"]}
    except HTTPException:
        return {"admin": False, "kind": "", "domain": ""}


@router.get("/api/admin/accounts")
def admin_accounts(user=Depends(verify_caller)):
    scope = _admin_scope(user)
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        rows.append({
            "address": str(profile.get("email") or key.replace(",", ".")),
            "kind": "business" if str(profile.get("accountType") or "").lower() == "business" else "personal",
            "status": str(profile.get("status") or "active"),
            "createdAt": str(profile.get("createdAt") or ""),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["address"])
    return {"accounts": rows[:500], "total": len(rows)}


@router.get("/api/admin/domains")
def admin_domains(user=Depends(verify_caller)):
    scope = _admin_scope(user)
    rows = []
    for key, entry in (rtdb.reference("domains").get() or {}).items():
        if not isinstance(entry, dict):
            continue
        owner_uid = str(entry.get("ownerUid") or "")
        owner_profile = rtdb.reference(f"users/{user_node(owner_uid)}").get() or {}
        saved = rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").get() or {}
        rows.append({
            "domain": str((saved or {}).get("domain") or key.replace(",", ".")),
            "owner": str(owner_profile.get("email") or owner_uid),
            "verified": bool((saved or {}).get("verified")),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["domain"] == scope["domain"]]
    rows.sort(key=lambda r: r["domain"])
    return {"domains": rows[:500]}


@router.get("/api/admin/space")
def admin_space(user=Depends(verify_caller)):
    scope = _admin_scope(user)
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        rows.append({
            "address": str(profile.get("email") or key.replace(",", ".")),
            "usedBytes": int(profile.get("storageUsedBytes") or 0),
            "limitBytes": int(profile.get("storageLimitBytes") or 0),
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["usedBytes"], reverse=True)
    return {"accounts": rows[:200]}


@router.get("/api/admin/payments")
def admin_payments(user=Depends(verify_caller)):
    scope = _admin_scope(user)
    rows = []
    for order_id, order in (rtdb.reference("billing_orders").get() or {}).items():
        if not isinstance(order, dict):
            continue
        # An owner is shown his company's orders only. The platform sees all of them.
        if scope["kind"] == "owner":
            domain = str(scope.get("domain") or "")
            address = str(order.get("address") or order.get("uid") or "").lower()
            if not domain or not address.endswith("@" + domain):
                continue
        rows.append({
            "id": order_id,
            "address": str(order.get("address") or order.get("uid") or ""),
            "plan": str(order.get("plan") or ""),
            "status": str(order.get("status") or ""),
            "createdAt": str(order.get("createdAt") or ""),
        })
    rows.sort(key=lambda r: r["createdAt"], reverse=True)
    return {"orders": rows[:200]}


@router.get("/api/admin/abuse")
def admin_abuse(user=Depends(verify_caller)):
    scope = _admin_scope(user)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    users = rtdb.reference("users").get() or {}
    rows = []
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        address = str(profile.get("email") or key.replace(",", "."))
        sent = rtdb.reference(f"{usage_path(address, 'daily')}/{today}").get() or 0
        plan = str(profile.get("plan") or "free").lower()
        rows.append({
            "address": address,
            "sentToday": int(sent or 0),
            "limit": PAID_DAILY_EXTERNAL_LIMIT if plan != "free" else FREE_DAILY_EXTERNAL_LIMIT,
        })
    if scope["kind"] == "owner":
        rows = [r for r in rows if scope["domain"] and r["address"].lower().endswith("@" + scope["domain"])]
    rows.sort(key=lambda r: r["sentToday"], reverse=True)
    return {"accounts": rows[:200]}


@router.get("/api/orgs/groups")
def org_list_groups(user=Depends(verify_caller)):
    """The addresses that reach a team, and who is in each one."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "groups").get() or {}
    rows = []
    if isinstance(stored, dict):
        for _key, item in stored.items():
            if not isinstance(item, dict) or not item.get("address"):
                continue
            rows.append({
                "address": item.get("address", ""),
                "members": [m for m in (item.get("members") or []) if isinstance(m, str)],
                "createdAt": item.get("createdAt", ""),
            })
    rows.sort(key=lambda r: r["address"])
    return {"domain": org.get("domain"), "groups": rows, "total": len(rows)}


@router.post("/api/orgs/groups")
def org_add_group(payload: GroupRequest, user=Depends(verify_caller)):
    """Make one address that delivers to everyone in it.

    A group is not a mailbox: it holds no mail of its own. Each person gets their own copy,
    so the pool still counts per person, and nobody can read anyone else's copy.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can make a group.")
    domain = str(org.get("domain") or "")
    local = (payload.address or "").strip().lower().split("@")[0]
    if not local or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,40}", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots and dashes for the group name.")
    address = f"{local}@{domain}"
    if _address_index_get(address):
        raise HTTPException(status_code=409, detail="That address is already a mailbox.")

    wanted = []
    for raw in payload.members or []:
        member = str(raw or "").strip().lower()
        if "@" not in member:
            member = f"{member}@{domain}"
        if member.endswith(f"@{domain}") and _address_index_get(member):
            wanted.append(member)
    if not wanted:
        raise HTTPException(status_code=400, detail="A group needs at least one person who already has a mailbox.")

    _org_ref(domain, f"groups/{_group_key(address)}").set({
        "address": address,
        "members": sorted(set(wanted)),
        "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "made", "address": address, "members": sorted(set(wanted))}


@router.delete("/api/orgs/groups/{address}")
def org_remove_group(address: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove a group.")
    _org_ref(str(org.get("domain")), f"groups/{_group_key(address)}").delete()
    return {"status": "removed", "address": address}


@router.get("/api/orgs/blocklist")
def org_list_blocked(user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    entries = _block_entries(str(org.get("domain")))
    rows = []
    for key, item in entries.items():
        if not isinstance(item, dict):
            continue
        rows.append({"value": item.get("value", key), "kind": item.get("kind", "address"),
                     "createdAt": item.get("createdAt", "")})
    rows.sort(key=lambda r: r["value"])
    return {"domain": org.get("domain"), "blocked": rows, "total": len(rows)}


@router.post("/api/orgs/blocklist")
def org_add_blocked(payload: BlockRequest, user=Depends(verify_caller)):
    """Stop mail from one sender, or from a whole company, before it reaches anyone."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can block a sender.")
    value = (payload.value or "").strip().lower().lstrip("@")
    if not value or "@" not in value and "." not in value:
        raise HTTPException(status_code=400, detail="Give an address like ravi@example.com, or a domain like example.com.")
    if "@" in value and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        raise HTTPException(status_code=400, detail="That is not an address.")
    kind = "address" if "@" in value else "domain"
    _org_ref(str(org.get("domain")), f"blocked/{rtdb_safe_key(value)}").set({
        "value": value, "kind": kind, "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "blocked", "value": value, "kind": kind}


@router.delete("/api/orgs/blocklist/{value}")
def org_remove_blocked(value: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change this list.")
    _org_ref(str(org.get("domain")), f"blocked/{rtdb_safe_key(value)}").delete()
    return {"status": "allowed", "value": value}


@router.get("/api/orgs/members/{address}/activity")
def org_member_activity(address: str, user=Depends(verify_caller)):
    """What happened in one mailbox: counts and times, never a subject or a body.

    The owner runs the company, so they may see that a mailbox is busy or quiet. They may
    not see what was said, and nothing here can carry a word of it.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    address = (address or "").strip().lower()
    member = _org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    days = own_ref(address, "activity/days").get() or {}
    recent = own_ref(address, "activity/recent").get() or {}
    if not isinstance(days, dict):
        days = {}
    if not isinstance(recent, dict):
        recent = {}
    events = []
    if isinstance(recent, dict):
        for _key, item in recent.items():
            if isinstance(item, dict):
                events.append({"kind": item.get("kind", ""), "detail": item.get("detail", ""), "at": item.get("at", "")})
    events.sort(key=lambda e: str(e.get("at") or ""), reverse=True)
    today = datetime.now(timezone.utc).date().isoformat()
    return {
        "address": address,
        "today": days.get(today, {}) if isinstance(days, dict) else {},
        "days": days if isinstance(days, dict) else {},
        "recent": events[:30],
        "lastSignIn": (read_profile(address) or {}).get("lastLoginAt", ""),
    }


@router.get("/api/orgs/members/{address}/aliases")
def org_list_aliases(address: str, user=Depends(verify_caller)):
    """The second names one person answers to, on the company's own domain."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")
    stored = own_ref(address, "aliases").get() or {}
    rows = []
    if isinstance(stored, dict):
        for _key, item in stored.items():
            if isinstance(item, dict) and item.get("address"):
                rows.append({"address": item.get("address"), "createdAt": item.get("createdAt", "")})
    rows.sort(key=lambda r: r["address"])
    return {"address": address, "aliases": rows, "total": len(rows)}


@router.post("/api/orgs/members/{address}/aliases")
def org_add_alias(address: str, payload: AliasRequest, user=Depends(verify_caller)):
    """Give one person a second address. It delivers to them, and never to anyone else."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add an alias.")
    domain = str(org.get("domain") or "")
    address = (address or "").strip().lower()
    member = _org_ref(domain, f"members/{rtdb_safe_key(address)}").get()
    if not isinstance(member, dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    local = (payload.alias or "").strip().lower().split("@")[0]
    if not local or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,40}", local):
        raise HTTPException(status_code=400, detail="Use letters, numbers, dots and dashes for the second name.")
    alias = f"{local}@{domain}"
    if alias == address:
        raise HTTPException(status_code=400, detail="That is already their address.")
    if _address_index_get(alias):
        raise HTTPException(status_code=409, detail="That address is already taken.")

    own_ref(address, f"aliases/{rtdb_safe_key(alias)}").set({
        "address": alias, "createdAt": datetime.now(timezone.utc).isoformat(),
    })
    _address_index_set(alias, address, kind="alias", domain=domain)
    return {"status": "added", "alias": alias, "for": address}


@router.delete("/api/orgs/members/{address}/aliases/{alias}")
def org_remove_alias(address: str, alias: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can remove an alias.")
    address = (address or "").strip().lower()
    alias = (alias or "").strip().lower()
    own_ref(address, f"aliases/{rtdb_safe_key(alias)}").delete()
    _address_index_release(alias)
    return {"status": "removed", "alias": alias}


@router.post("/api/orgs/members/{address}/vacation")
def org_set_vacation(address: str, payload: VacationRequest, user=Depends(verify_caller)):
    """An out of office reply, set for one person by the owner.

    It answers once to each sender per day, and never answers a machine, so two mailboxes
    on holiday cannot talk to each other for ever.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    record["vacation"] = {
        "on": bool(payload.on),
        "message": (payload.message or "").strip()[:600],
        "until": (payload.until or "").strip()[:10],
        "setBy": uid,
        "setAt": datetime.now(timezone.utc).isoformat(),
    }
    write_profile(address, record)
    return {"address": address, **record["vacation"]}


@router.get("/api/orgs/members/{address}/vacation")
def org_get_vacation(address: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    stored = record.get("vacation") or {}
    return {"address": address, **{k: stored.get(k, "" if k != "on" else False) for k in ("on", "message", "until")}}


@router.post("/api/orgs/members/{address}/policy")
def org_set_policy(address: str, payload: PolicyRequest, user=Depends(verify_caller)):
    """What one person is allowed to do with their mail, set by the owner.

    Two things, and both are about sending: who they may write to, and how many outside
    mails a day. Nothing here touches what they can read.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")

    record = read_profile(address) or {}
    policy = record.get("policy") if isinstance(record.get("policy"), dict) else {}
    scope = (payload.scope or "").strip().lower()
    if scope:
        if scope not in ("anyone", "internal"):
            raise HTTPException(status_code=400, detail="Say anyone or internal.")
        policy["scope"] = scope
    if payload.outsideLimit is not None:
        limit = int(payload.outsideLimit)
        if limit < 0 or limit > 2000:
            raise HTTPException(status_code=400, detail="Give a daily number between 0 and 2000.")
        policy["outsideLimit"] = limit
    policy["setBy"] = uid
    policy["setAt"] = datetime.now(timezone.utc).isoformat()
    record["policy"] = policy
    write_profile(address, record)
    return {"address": address, **policy}


@router.get("/api/orgs/members/{address}/policy")
def org_get_policy(address: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    policy = record.get("policy") if isinstance(record.get("policy"), dict) else {}
    return {
        "address": address,
        "scope": policy.get("scope", "anyone"),
        "outsideLimit": int(policy.get("outsideLimit", 0) or 0),
    }


@router.get("/api/orgs/security")
def org_get_security(user=Depends(verify_caller)):
    """The rules this company sets for its people's passwords and sign in."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "security").get() or {}
    if not isinstance(stored, dict):
        stored = {}
    return {
        "domain": org.get("domain"),
        "minLength": int(stored.get("minLength", 8) or 8),
        "needNumber": bool(stored.get("needNumber", True)),
        "needSymbol": bool(stored.get("needSymbol", False)),
        "requireCode": bool(stored.get("requireCode", False)),
    }


@router.post("/api/orgs/security")
def org_set_security(payload: SecurityRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can change this.")
    domain = str(org.get("domain") or "")
    current = _org_ref(domain, "security").get() or {}
    if not isinstance(current, dict):
        current = {}
    if payload.minLength is not None:
        if payload.minLength < 6 or payload.minLength > 40:
            raise HTTPException(status_code=400, detail="Give a length between 6 and 40.")
        current["minLength"] = int(payload.minLength)
    if payload.needNumber is not None:
        current["needNumber"] = bool(payload.needNumber)
    if payload.needSymbol is not None:
        current["needSymbol"] = bool(payload.needSymbol)
    if payload.requireCode is not None:
        current["requireCode"] = bool(payload.requireCode)
    current["setBy"] = uid
    current["setAt"] = datetime.now(timezone.utc).isoformat()
    _org_ref(domain, "security").set(current)
    return {"domain": domain, **{k: current.get(k) for k in ("minLength", "needNumber", "needSymbol", "requireCode")}}


@router.post("/api/orgs/members/import")
def org_import_members(payload: ImportRequest, user=Depends(verify_caller)):
    """Make many mailboxes from a list, in one go.

    Each name goes through the same checks as one made by hand: the plan must be paid, the
    address must be free, and a password stays unknown until the person sets their own.
    Nothing here is all-or-nothing: what can be made is made, and what cannot is reported.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can add people.")

    plan = str(org.get("plan") or "").strip().lower()
    if plan not in ("basic", "business"):
        raise HTTPException(status_code=402,
                            detail="Buy a plan first. No mailbox can be made until the plan is paid.")

    domain = str(org.get("domain") or "").lower()
    wanted = []
    seen = set()
    for raw in payload.addresses or []:
        name = str(raw or "").strip().lower()
        if not name:
            continue
        if "@" not in name:
            name = f"{name}@{domain}"
        if name in seen:
            continue
        seen.add(name)
        wanted.append(name)

    if not wanted:
        raise HTTPException(status_code=400, detail="Give at least one name.")
    if len(wanted) > 200:
        raise HTTPException(status_code=400, detail="Two hundred at a time, please.")

    made, skipped = [], []
    for address in wanted:
        local = address.split("@")[0]
        if not address.endswith("@" + domain):
            skipped.append({"address": address, "why": f"not on {domain}"})
            continue
        if not re.match(r"^[a-z0-9][a-z0-9._-]{1,29}$", local):
            skipped.append({"address": address, "why": "not a usable name"})
            continue
        if _address_index_get(address):
            skipped.append({"address": address, "why": "already taken"})
            continue
        try:
            auth.create_user(uid=address, email=address, password=secrets.token_urlsafe(24),
                             display_name=local, email_verified=True)
        except auth.EmailAlreadyExistsError:
            skipped.append({"address": address, "why": "already has a login"})
            continue
        except Exception as error:
            skipped.append({"address": address, "why": f"could not make the login: {error}"})
            continue

        now_iso = datetime.now(timezone.utc).isoformat()
        write_profile(address, {
            "name": local, "email": address, "accountType": "business",
            "plan": plan, "orgDomain": domain, "status": "invited",
            "storageUsedBytes": 0, "createdAt": now_iso,
        })
        _org_ref(domain, f"members/{rtdb_safe_key(address)}").set({
            "address": address, "role": "employee", "status": "invited",
            "addedAt": now_iso, "usedBytes": 0,
        })
        _address_index_set(address, address, kind="mailbox", domain=domain)
        made.append(address)

    return {"made": made, "skipped": skipped, "total": len(wanted)}


@router.get("/api/orgs/catchall")
def org_get_catchall(user=Depends(verify_caller)):
    """The mailbox that takes mail sent to a name that does not exist."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    stored = _org_ref(str(org.get("domain")), "catchAll").get() or ""
    return {"domain": org.get("domain"), "address": str(stored or "")}


@router.post("/api/orgs/catchall")
def org_set_catchall(payload: CatchAllRequest, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    domain = str(org.get("domain") or "")
    address = (payload.address or "").strip().lower()
    if not address:
        _org_ref(domain, "catchAll").delete()
        return {"domain": domain, "address": ""}
    if "@" not in address:
        address = f"{address}@{domain}"
    if not _address_index_get(address):
        raise HTTPException(status_code=400, detail="That mailbox does not exist yet. Make it first.")
    _org_ref(domain, "catchAll").set(address)
    return {"domain": domain, "address": address}


@router.get("/api/orgs/overview")
def org_overview(user=Depends(verify_caller)):
    """One screen for the owner: how many people, how much space, and how the week went.

    Counts and days only. Nothing here can read a subject or a body, and an employee is not
    allowed this view at all.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=404, detail="This account has no company.")
    if str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner sees the whole company.")

    domain = str(org.get("domain") or "")
    members = org.get("members") if isinstance(org.get("members"), dict) else {}
    people = [m for m in members.values() if isinstance(m, dict)]
    storage = org.get("storage") if isinstance(org.get("storage"), dict) else {}

    # The last seven days, counted from what each mailbox recorded for itself.
    days = []
    today = datetime.now(timezone.utc).date()
    for back in range(6, -1, -1):
        day = (today - timedelta(days=back)).isoformat()
        received = sent = 0
        for member in people:
            address = str(member.get("address") or "")
            if not address:
                continue
            counter = own_ref(address, f"activity/days/{day}").get() or {}
            if isinstance(counter, dict):
                received += int(counter.get("received", 0) or 0)
                sent += int(counter.get("sent", 0) or 0)
        days.append({"day": day, "received": received, "sent": sent})

    busiest = sorted(people, key=lambda m: int(m.get("usedBytes", 0) or 0), reverse=True)[:5]

    return {
        "domain": domain,
        "plan": str(org.get("plan") or "pending"),
        "people": len(people),
        "active": len([m for m in people if str(m.get("status") or "") == "active"]),
        "invited": len([m for m in people if str(m.get("status") or "") != "active"]),
        "suspended": len([m for m in people if str(m.get("status") or "") == "suspended"]),
        "usedBytes": int(storage.get("usedBytes", 0) or 0),
        "limitBytes": int(storage.get("limitBytes", 0) or 0),
        "days": days,
        "busiest": [
            {"address": str(m.get("address") or ""), "usedBytes": int(m.get("usedBytes", 0) or 0)}
            for m in busiest
        ],
        "weekReceived": sum(d["received"] for d in days),
        "weekSent": sum(d["sent"] for d in days),
    }


@router.get("/api/orgs/members/{address}/signature")
def org_get_signature(address: str, user=Depends(verify_caller)):
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can see this.")
    record = read_profile((address or "").strip().lower()) or {}
    return {"address": address, "text": str(record.get("signature") or "")}


@router.post("/api/orgs/members/{address}/signature")
def org_set_signature(address: str, payload: SignatureRequest, user=Depends(verify_caller)):
    """The line every mail from one person ends with, written by the owner.

    A company's own words belong on its own mail, and nobody has to type them again.
    """
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org or str(org.get("ownerUid") or "") != uid:
        raise HTTPException(status_code=403, detail="Only the owner can set this.")
    address = (address or "").strip().lower()
    if not isinstance(_org_ref(str(org.get("domain")), f"members/{rtdb_safe_key(address)}").get(), dict):
        raise HTTPException(status_code=404, detail="That person is not on this account.")
    text = (payload.text or "").strip()[:600]
    record = read_profile(address) or {}
    record["signature"] = text
    write_profile(address, record)
    return {"address": address, "text": text}


@router.get("/api/orgs/storage")
def org_storage(user=Depends(verify_caller)):
    """The company's one space, and each person's share of it. The owner's screen reads this."""
    uid = user["uid"]
    org = _org_for_uid(uid)
    if not org:
        raise HTTPException(status_code=403, detail="Only a business account has a company space.")
    storage = org.get("storage") or {}
    members = org.get("members") or {}
    is_owner = str(org.get("ownerUid") or "") == uid
    if not is_owner:
        mine = (members.get(rtdb_safe_key(uid)) or {})
        return {
            "domain": org.get("domain"),
            "isOwner": False,
            "plan": org.get("plan", "pending"),
            "limitBytes": 0,
            "usedBytes": int(mine.get("usedBytes") or 0),
            "members": [],
        }
    profile = read_profile(uid)
    return {
        "domain": org.get("domain"),
        "isOwner": True,
        "plan": org.get("plan") or profile.get("plan", "pending"),
        "planEndsAt": profile.get("planEndsAt", ""),
        "limitBytes": int(storage.get("limitBytes") or 0),
        "usedBytes": int(storage.get("usedBytes") or 0),
        "members": [
            {
                "address": str((row or {}).get("address") or key.replace(",", ".")),
                "role": str((row or {}).get("role") or "employee"),
                "usedBytes": int((row or {}).get("usedBytes") or 0),
            }
            for key, row in members.items()
            if isinstance(row, dict)
        ],
    }


@router.get("/api/domains")
def list_domains(user=Depends(verify_caller)):
    """Every domain this account has added, with its records and its state.

    Without this the screen opened empty every time, so a domain added yesterday looked
    as if it had never been added.
    """
    uid = user["uid"]
    stored = own_ref(uid, "domains").get() or {}
    if not isinstance(stored, dict) or not stored:
        pointers = rtdb.reference("domains").get() or {}
        recovered = {}
        if isinstance(pointers, dict):
            for key, value in pointers.items():
                owner = str((value or {}).get("ownerUid") or "") if isinstance(value, dict) else ""
                if owner == uid:
                    recovered[key] = {
                        "domain": key.replace(",", "."),
                        "ownerUid": uid,
                        "verified": False,
                        "createdAt": "",
                        "provider": ses.provider(),
                        "dnsRecords": [],
                    }
        if recovered:
            stored = recovered
    rows = []
    if isinstance(stored, dict):
        for key, item in list(stored.items()):
            if not isinstance(item, dict) or not item.get("domain"):
                continue
            # A domain added before the switch still carries the old road's records. They are
            # made again for the road in use, so nobody is shown records that cannot work.
            if str(item.get("provider", "")) != ses.provider() and ses.provider() == "ses":
                try:
                    fresh = ses.create_identity(item["domain"])
                    fresh.append({
                        "type": "TXT",
                        "host": "@",
                        "value": next(
                            (r["value"] for r in item.get("dnsRecords", [])
                             if str(r.get("value", "")).startswith("eyemail-verify=")),
                            "",
                        ),
                        "status": "pending",
                    })
                    item["dnsRecords"] = [r for r in fresh if r.get("value")]
                    item["provider"] = "ses"
                    item["verified"] = False
                    own_ref(uid, f"domains/{key}").set(item)
                except Exception as error:
                    print(f"[domains] refresh failed domain={item.get('domain')} {error}", flush=True)
            rows.append({
                "domain": item["domain"],
                "verified": bool(item.get("verified")),
                "provider": str(item.get("provider", "")),
                "createdAt": item.get("createdAt", ""),
                "checkedAt": item.get("checkedAt", ""),
                "dnsRecords": item.get("dnsRecords", []),
            })
    rows.sort(key=lambda r: r["domain"])
    return {"domains": rows, "provider": ses.provider()}


@router.post("/api/domains/remove")
def remove_business_domain(payload: RemoveDomainRequest, user=Depends(verify_caller)):
    """Give a domain back, so it can be added again by anyone.

    Both records go: the copy inside the account, and the one line at the top that says who
    owns it. A domain left half removed is worse than one never added.
    """
    uid = user["uid"]
    domain = payload.domain.strip().lower()
    if not domain:
        raise HTTPException(status_code=400, detail="Which domain?")
    safe_dom = rtdb_safe_key(domain)

    shared = rtdb.reference(f"domains/{safe_dom}").get()
    owner = (shared or {}).get("ownerUid") if isinstance(shared, dict) else None
    if owner and owner != uid:
        raise HTTPException(status_code=403, detail="This domain belongs to another account.")

    own_ref(uid, f"domains/{safe_dom}").delete()
    rtdb.reference(f"domains/{safe_dom}").delete()
    if ses.configured():
        ses.delete_identity(domain)
    return {"status": "removed", "domain": domain}


@router.post("/api/domains/check")
def check_business_domain(payload: DomainCheckRequest, user=Depends(verify_caller)):
    """Look the domain up for real, and say which record is still missing.

    Until this existed a domain could be added and never became verified, so the records
    the app showed were never confirmed and mail always left as eyemail.in. The check is
    what turns a promise into a fact.
    """
    uid = user["uid"]
    domain = payload.domain.strip().lower()
    safe_dom = rtdb_safe_key(domain)
    own_ref = own_ref(uid, f"domains/{safe_dom}")
    record = own_ref.get()
    if not record:
        raise HTTPException(status_code=404, detail="Add the domain first.")
    if str(record.get("ownerUid", uid)) != uid:
        raise HTTPException(status_code=403, detail="This domain belongs to another account.")

    wanted_token = ""
    for item in record.get("dnsRecords", []):
        if item.get("type") == "TXT" and str(item.get("value", "")).startswith("eyemail-verify="):
            wanted_token = str(item.get("value"))
            break

    txts = dns_lookup("TXT", domain)
    mxs = dns_lookup("MX", domain)
    spfs = [t for t in txts if t.lower().startswith("v=spf1")]

    on_amazon = ses.provider() == "ses"

    token_ok = bool(wanted_token) and any(wanted_token in t for t in txts)
    if on_amazon:
        mx_ok = any("inbound-smtp." in m and "amazonaws.com" in m for m in mxs)
        spf_ok = any("amazonses.com" in t.lower() for t in spfs)
    else:
        mx_ok = any(m.endswith("cloudflare.net") or m.endswith("mx.cloudflare.net") for m in mxs)
        spf_ok = any("brevo" in t.lower() for t in spfs)

    # The three CNAME records are what Amazon actually needs before it will send as the domain.
    cnames = []
    for item in record.get("dnsRecords", []):
        if item.get("type") == "CNAME":
            cnames.extend(dns_lookup("CNAME", str(item.get("host", ""))))
    dkim_hosts = [
        item.get("host", "")
        for item in record.get("dnsRecords", [])
        if item.get("type") == "CNAME"
    ]
    dkim_ok = True
    if on_amazon and dkim_hosts:
        dkim_ok = all(
            any(c.startswith(host.split(".")[0]) for c in cnames) for host in dkim_hosts
        )

    for item in record.get("dnsRecords", []):
        if item.get("type") == "TXT" and str(item.get("value", "")).startswith("eyemail-verify="):
            item["status"] = "found" if token_ok else "pending"
        elif item.get("type") == "MX":
            item["status"] = "found" if mx_ok else "pending"
        elif item.get("type") == "TXT" and "spf1" in str(item.get("value", "")).lower():
            item["status"] = "found" if spf_ok else "pending"
        elif item.get("type") == "CNAME":
            own = dns_lookup("CNAME", str(item.get("host", "")))
            item["status"] = "found" if own else "pending"

    verified = token_ok and mx_ok and spf_ok and dkim_ok
    record["verified"] = verified
    record["checkedAt"] = datetime.now(timezone.utc).isoformat()
    if verified:
        record["verifiedAt"] = record.get("checkedAt")
    own_ref.set(record)

    missing = []
    if not token_ok:
        missing.append("the verification TXT record")
    if not mx_ok:
        missing.append("the MX record")
    if not spf_ok:
        missing.append("the SPF record")
    if not dkim_ok:
        missing.append("the three DKIM records")

    return {
        "domain": domain,
        "verified": verified,
        "missing": missing,
        "dnsRecords": record.get("dnsRecords", []),
        # Said plainly, because it is the one step this server cannot do for them.
        # Said plainly, and only about the road that is actually carrying mail.
        "note": (
            "Records found. This domain now sends and receives on its own."
            if on_amazon
            else "Records found. Add this domain in Brevo and authenticate it there, "
                 "or mail will still leave as eyemail.in."
        )
        if verified else "",
    }


@router.post("/api/internal/send-mail")
def internal_send_mail(payload: InternalSendMailRequest, _=Depends(verify_internal_secret)):
    """Allows other Indoworkspace apps to send OTPs/alerts without sharing user accounts."""
    to_email = payload.to.strip().lower()
    subject = payload.subject.strip()
    body = payload.body.strip()
    sender_name = payload.sender_name.strip() or "Indoworkspace Security"
    now_iso = datetime.now(timezone.utc).isoformat()
    snippet = re.sub(r"\s+", " ", body)[:120]

    # A runaway caller on your side must not be able to flood a mailbox.
    take_slot("system/limits/internal", max_count=120, window_seconds=60)

    if to_email.endswith(f"@{DOMAIN_NAME}"):
        target_uid = uid_for_address(to_email)
        if not target_uid:
            # Say what was looked for, so the log answers "why was it not delivered".
            print(f"[internal-mail] no login record for {to_email}", flush=True)
            raise HTTPException(status_code=404, detail="Eyemail recipient does not exist")

        target_profile = read_profile(target_uid)
        _used, _limit, target_full = storage_state(target_profile)
        if target_full:
            raise HTTPException(status_code=507, detail="Recipient mailbox is full.")
        stored = fs_db.collection("users").document(target_uid).collection("emails").add({
            "from": f"noreply@{DOMAIN_NAME}",
            "fromName": sender_name,
            "to": to_email,
            "subject": subject,
            "body": body,
            "snippet": snippet,
            "folder": "inbox",
            "read": False,
            "starred": False,
            "timestamp": firestore.SERVER_TIMESTAMP,
            "createdAt": now_iso,
        })
        # The mail took space in that mailbox, so the counter moves there too.
        storage_add(target_uid, len(body.encode("utf-8")) + len(subject.encode("utf-8")) + 256)
        return {"status": "sent", "delivery": "internal_free"}

    send_via_brevo(sender_name, f"noreply@{DOMAIN_NAME}", to_email, subject, body)
    return {"status": "sent", "delivery": "brevo_free"}


@router.post("/api/internal/cleanup-connector")
def cleanup_connector(dry: int = 1, days: int = 30, x_api_key: str = Header(None)):
    """One pass over the connector records, removing what can never be used again.

    Removed: expired tokens, codes that were never exchanged, tokens whose account is gone,
    and app list lines not used for `days` days. Kept: everything still in use.
    Call it with dry=1 first, which only counts, then dry=0 to delete.
    """
    if not INTERNAL_API_SECRET or not x_api_key or not secrets.compare_digest(x_api_key, INTERNAL_API_SECRET):
        raise HTTPException(status_code=403, detail="Not allowed.")

    now = datetime.now(timezone.utc)
    cutoff = now.timestamp() - days * 86400
    counts = {"expiredTokens": 0, "deadCodes": 0, "orphanTokens": 0, "idleApps": 0}
    users = rtdb.reference("users").get() or {}
    live_uids = set()
    if isinstance(users, dict):
        for profile in users.values():
            if isinstance(profile, dict):
                live_uids.add(str(profile.get("uid") or "")) if profile.get("uid") else None

    def account_alive(uid: str) -> bool:
        # A uid is an address in this product, so the users node is asked by its key.
        return bool(uid) and rtdb.reference(f"users/{rtdb_safe_key(uid)}").get() is not None

    for node, label in (("mcp_oauth_tokens", "expiredTokens"), ("mcp_oauth_codes", "deadCodes")):
        rows = rtdb.reference(node).get() or {}
        if not isinstance(rows, dict):
            continue
        for key, entry in list(rows.items()):
            if not isinstance(entry, dict):
                continue
            uid = str(entry.get("uid") or "")
            expires = entry.get("expiresAt") or entry.get("createdAt") or ""
            stale = False
            try:
                if isinstance(expires, (int, float)):
                    stale = float(expires) < now.timestamp()
                elif isinstance(expires, str) and expires:
                    stale = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() < now.timestamp()
            except Exception:
                stale = False
            if node == "mcp_oauth_codes" and not stale:
                # A code lives minutes, not days.
                try:
                    made = datetime.fromisoformat(str(entry.get("createdAt", "")).replace("Z", "+00:00"))
                    stale = made.timestamp() < now.timestamp() - 3600
                except Exception:
                    stale = False
            if not account_alive(uid):
                counts["orphanTokens" if node == "mcp_oauth_tokens" else "deadCodes"] += 1
                if not dry:
                    rtdb.reference(f"{node}/{key}").delete()
                continue
            if stale:
                counts[label] += 1
                if not dry:
                    rtdb.reference(f"{node}/{key}").delete()

    # App registrations that nothing points at any more.
    live_clients = set()
    for node in ("mcp_oauth_tokens", "mcp_oauth_codes"):
        rows = rtdb.reference(node).get() or {}
        if isinstance(rows, dict):
            for entry in rows.values():
                if isinstance(entry, dict):
                    cid = str(entry.get("clientId") or entry.get("client_id") or "")
                    if cid:
                        live_clients.add(cid)
    counts["idleClients"] = 0
    clients = rtdb.reference("mcp_oauth_clients").get() or {}
    if isinstance(clients, dict):
        for client_id, client in list(clients.items()):
            if client_id in live_clients:
                continue
            made = str((client or {}).get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                age = days * 86400
            if age < 86400:
                continue  # a fresh registration may still be in the middle of signing in
            counts["idleClients"] += 1
            if not dry:
                rtdb.reference(f"mcp_oauth_clients/{client_id}").delete()

    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        apps = profile.get("mcp", {}).get("apps") if isinstance(profile.get("mcp"), dict) else None
        if not isinstance(apps, dict):
            continue
        for app_key, app in list(apps.items()):
            if not isinstance(app, dict):
                continue
            last = str(app.get("lastUsedAt") or "")
            try:
                used = datetime.fromisoformat(last.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if used < cutoff:
                counts["idleApps"] += 1
                if not dry:
                    rtdb.reference(f"users/{key}/mcp/apps/{app_key}").delete()

    # The sign in log: keep a week, drop the rest, or it grows with every connection.
    counts["logEntries"] = 0
    keep_after = (now - timedelta(days=7)).isoformat()
    recent = rtdb.reference("mcp_oauth_log/_recent").get() or {}
    if isinstance(recent, dict):
        for key, entry in list(recent.items()):
            at = str((entry or {}).get("at") or "") if isinstance(entry, dict) else ""
            if at and at < keep_after:
                counts["logEntries"] += 1
                if not dry:
                    rtdb.reference(f"mcp_oauth_log/_recent/{key}").delete()
    by_client = rtdb.reference("mcp_oauth_log/by_client").get() or {}
    if isinstance(by_client, dict):
        for client_id, entry in list(by_client.items()):
            at = str((entry or {}).get("at") or "") if isinstance(entry, dict) else ""
            if at and at < keep_after:
                counts["logEntries"] += 1
                if not dry:
                    rtdb.reference(f"mcp_oauth_log/by_client/{client_id}").delete()

    # A domain claimed but never verified is released, so the real owner can have it.
    counts["releasedDomains"] = 0
    claimed = rtdb.reference("domains").get() or {}
    if isinstance(claimed, dict):
        for key, entry in list(claimed.items()):
            if not isinstance(entry, dict):
                continue
            owner_uid = str(entry.get("ownerUid") or "")
            if not owner_uid:
                continue
            saved = rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").get() or {}
            if isinstance(saved, dict) and saved.get("verified"):
                continue
            made = str((saved or {}).get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 3600:
                continue
            counts["releasedDomains"] += 1
            if not dry:
                rtdb.reference(f"domains/{key}").delete()
                rtdb.reference(f"users/{user_node(owner_uid)}/domains/{key}").delete()

    # A mailbox whose login was removed in the console: finish the job.
    counts["orphanMailboxes"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        uid = str(profile.get("uid") or profile.get("email") or key.replace(",", "."))
        try:
            auth.get_user(uid)
        except auth.UserNotFoundError:
            counts["orphanMailboxes"] += 1
            _purge_orphan_mailbox(key, profile, bool(dry))
        except Exception:
            continue

    # A personal profile keeps no kind and no plan any more. Old ones are trimmed here, so
    # nobody has to run a script.
    counts["trimmedProfiles"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        if str(profile.get("accountType") or "personal").lower() == "business":
            continue
        spare = [f for f in ("accountType", "plan") if f in profile]
        if not spare:
            continue
        counts["trimmedProfiles"] += 1
        if not dry:
            for field in spare:
                rtdb.reference(f"users/{key}/{field}").delete()

    # A last call line was written for support and read by nobody. Old ones go.
    counts["lastCallLines"] = 0
    for key, profile in (users.items() if isinstance(users, dict) else []):
        if not isinstance(profile, dict):
            continue
        if rtdb.reference(f"users/{key}/mcp/lastCall").get() is not None:
            counts["lastCallLines"] += 1
            if not dry:
                rtdb.reference(f"users/{key}/mcp/lastCall").delete()

    # A signup that was never finished leaves a pending node with a code in it, for ever.
    counts["abandonedSignups"] = 0
    pending = rtdb.reference("pending").get() or {}
    if isinstance(pending, dict):
        for key, entry in list(pending.items()):
            made = str((entry or {}).get("createdAt") or "") if isinstance(entry, dict) else ""
            if not made:
                continue
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 86400:
                continue
            counts["abandonedSignups"] += 1
            if not dry:
                rtdb.reference(f"pending/{key}").delete()

    # A payment that was never completed is not a record worth keeping after a month.
    counts["staleOrders"] = 0
    try:
        orders = {doc.id: (doc.to_dict() or {}) for doc in fs_db.collection("billingOrders").stream()}
    except Exception:
        orders = {}
    if isinstance(orders, dict):
        for order_id, order in list(orders.items()):
            if not isinstance(order, dict):
                continue
            status = str(order.get("status") or "").lower()
            if status in ("paid", "active"):
                continue
            made = str(order.get("createdAt") or "")
            try:
                age = now.timestamp() - datetime.fromisoformat(made.replace("Z", "+00:00")).timestamp()
            except Exception:
                continue
            if age < 30 * 86400:
                continue
            counts["staleOrders"] += 1
            if not dry:
                fs_db.collection("billingOrders").document(order_id).delete()

    return {"dryRun": bool(dry), "days": days, "removed": counts}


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

