"""send_mail: one mail out, at once, and the answer says whether it left.

There is no queue and no approval step: the person already allowed this app to send, so a
send is a send. What the app gets back is the truth — sent, or the reason it was not — so it
can tell the person instead of asking them again.
"""

TOOL = {
    "name": "send_mail",
    "description": (
        "Send one mail from the person's Eyemail mailbox, right now. The answer says whether "
        "it was sent; when it was not, it carries the reason (mailbox full, provider refused, "
        "and so on). Tell the person the outcome in their own words. There is nothing to "
        "approve and nothing waiting in a queue."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "to": {"type": "string", "description": "Recipient address."},
            "subject": {"type": "string"},
            "body": {"type": "string"},
        },
        "required": ["to", "subject", "body"],
    },
}


async def run(ctx, args):
    to = str(args.get("to") or "").strip()
    subject = str(args.get("subject") or "").strip()
    body = str(args.get("body") or "").strip()
    if "@" not in to or to.count("@") != 1:
        return f"'{to}' is not a complete address, so nothing was sent."
    if not body:
        return "The mail has no text, so nothing was sent."

    sent, reason = ctx.send_now(to, subject or "(No Subject)", body)
    if sent:
        return f"Sent to {to} with the subject '{subject or '(No Subject)'}'."

    # A failed send is kept as a draft so the words are not lost, and the reason is given
    # as it is, so the person can decide what to do next.
    ctx.draft(to, subject or "(No Subject)", body)
    return (f"NOT sent. {reason} A copy is in Drafts so the message is not lost. "
            "Tell the person it did not send and why.")
