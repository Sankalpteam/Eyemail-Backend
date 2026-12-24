"""reply_mail: an answer that goes out at once and says whether it did.

The person already allowed this app to send, so a reply is sent, not parked. The answer
carries the outcome, and the reason when it did not leave.
"""

TOOL = {
    "name": "reply_mail",
    "description": (
        "Send a reply to one mail, right now, quoting the original under it. The answer says "
        "whether it was sent, and why not when it failed. There is nothing to approve and "
        "nothing waiting in a queue."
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

    sent, reason = ctx.send_now(to, subject, body + quoted)
    if sent:
        return f"Sent the reply to {to}, subject '{subject}'."
    ctx.draft(to, subject, body + quoted)
    return (f"NOT sent. {reason} The reply is in Drafts so the words are not lost. "
            "Tell the person it did not send and why.")
