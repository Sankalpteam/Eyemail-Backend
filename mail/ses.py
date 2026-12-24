"""Amazon SES, kept in one place.

Two jobs: send a mail, and tell Amazon that a domain belongs to an account so it can both
send as that domain and receive for it. Nothing here runs unless the keys are on the server,
so the app keeps working exactly as it did before the switch.
"""
from __future__ import annotations

import os
from typing import Any

REGION = os.environ.get("AWS_REGION", "").strip()
ACCESS_KEY = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
SECRET_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()

# Which road carries mail today. "ses" once the keys are in place, "brevo" until then.
PROVIDER = os.environ.get("MAIL_PROVIDER", "").strip().lower()


def configured() -> bool:
    """True only when a region and both keys are present."""
    return bool(REGION and ACCESS_KEY and SECRET_KEY)


def provider() -> str:
    """The road actually in use: Amazon when it is configured and chosen, else the old one."""
    if configured() and PROVIDER in ("", "ses"):
        return "ses"
    return "brevo"


def _client(service: str):
    import boto3  # imported here, so the app starts without it when Amazon is not used

    return boto3.client(
        service,
        region_name=REGION,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET_KEY,
    )


def create_identity(domain: str) -> list[dict[str, str]]:
    """Register a domain with Amazon, and return the records the owner must add.

    Three CNAME records prove the domain is theirs; the MX record sends incoming mail to
    Amazon; the SPF line lets Amazon send as the domain without being called a forger.
    """
    client = _client("sesv2")
    answer = client.create_email_identity(EmailIdentity=domain)
    tokens = answer.get("DkimAttributes", {}).get("Tokens", []) or []
    records: list[dict[str, str]] = [
        {
            "type": "CNAME",
            "host": f"{token}._domainkey.{domain}",
            "value": f"{token}.dkim.amazonses.com",
            "status": "pending",
        }
        for token in tokens
    ]
    records.append(
        {
            "type": "MX",
            "host": "@",
            "value": f"inbound-smtp.{REGION}.amazonaws.com",
            "priority": 10,
            "status": "pending",
        }
    )
    records.append(
        {
            "type": "TXT",
            "host": "@",
            "value": "v=spf1 include:amazonses.com ~all",
            "status": "pending",
        }
    )
    return records


def identity_exists(domain: str) -> bool:
    try:
        client = _client("sesv2")
        client.get_email_identity(EmailIdentity=domain)
        return True
    except Exception:
        return False


def delete_identity(domain: str) -> None:
    """Give the domain back to Amazon's pool, so it can be added again later."""
    try:
        _client("sesv2").delete_email_identity(EmailIdentity=domain)
    except Exception as error:  # a domain that was never there is not an error worth raising
        print(f"[ses] delete identity failed domain={domain} {error}", flush=True)


def send(
    sender_name: str,
    sender_email: str,
    to_email: str,
    subject: str,
    body: str,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    in_reply_to: str = "",
    references: str = "",
    attachments: list[dict] | None = None,
) -> dict[str, Any]:
    """Send one mail through Amazon, in the same shape the old road returned."""
    from email.message import EmailMessage
    from email.utils import formataddr, make_msgid

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr((sender_name or "", sender_email))
    message["To"] = to_email
    if cc:
        message["Cc"] = ", ".join(cc)
    if bcc:
        message["Bcc"] = ", ".join(bcc)
    message_id = make_msgid(domain=sender_email.split("@")[-1] or None)
    message["Message-ID"] = message_id
    if in_reply_to:
        message["In-Reply-To"] = in_reply_to
    if references:
        message["References"] = references
    message.set_content(body or "")

    # The files sit in R2; the mail carries a copy of them, so the person who receives it
    # has them even though they cannot reach our storage.
    for item in (attachments or []):
        try:
            from shared.core import r2_get

            data, kind = r2_get(str(item.get("key") or ""))
            maintype, _, subtype = (kind or "application/octet-stream").partition("/")
            message.add_attachment(
                data,
                maintype=maintype or "application",
                subtype=subtype or "octet-stream",
                filename=str(item.get("name") or "file"),
            )
        except Exception as exc:
            print(f"[ses] attachment skipped {item.get('name')}: {exc}", flush=True)

    recipients = [to_email] + list(cc or []) + list(bcc or [])
    _client("sesv2").send_email(
        FromEmailAddress=formataddr((sender_name or "", sender_email)),
        Destination={"ToAddresses": [to_email], "CcAddresses": list(cc or []), "BccAddresses": list(bcc or [])},
        Content={"Raw": {"Data": message.as_string()}},
    )
    return {"messageId": message_id, "recipients": recipients}
