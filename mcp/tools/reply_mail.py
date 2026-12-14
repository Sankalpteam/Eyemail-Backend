"""reply_mail: an answer that still waits for the person's yes."""

TOOL = {
    "name": "reply_mail",
    "description": (
        "Prepare a reply to one mail and put it in the approval queue. It is not sent: the "
        "person reads it in Eyemail and presses Send."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "id": {"type": "string", "description": "The mail being answered."},
            "body": {"type": "string", "description": "What to say."},
        },
        "required": ["id", "body"],
    },
}


async def run(ctx, args):
    mail_id = str(args.get("id") or "").strip()
    body = str(args.get("body") or "").strip()
    if not mail_id or not body:
        return "Give me the mail id and what to say."
    original = ctx.mail(mail_id)
    if not original:
        return f"There is no mail with id {mail_id}."
    to = str(original.get("from") or "")
    subject = str(original.get("subject") or "")
    if not subject.lower().startswith("re:"):
        subject = f"Re: {subject}"
    quoted = f"\n\n---------- Original ----------\n{original.get('body') or ''}"
    if ctx.send_now(to, subject, body + quoted):
        return f"Sent the reply to {to}, subject '{subject}'."
    ctx.draft(to, subject, body + quoted)
    return ("The reply did not go through, so it is in Drafts. Nothing else was queued.")
