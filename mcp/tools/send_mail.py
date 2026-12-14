"""send_mail: one mail out, and only after the person approves it.

The first version does not send on the assistant's word. It writes the mail into Drafts and
says so, because a connected app that can send without a person reading it is a mailbox
that can be made to say anything.
"""

TOOL = {
    "name": "send_mail",
    "description": (
        "Prepare one mail and put it in Drafts. It is not sent: the person opens Eyemail, "
        "reads it, and presses Send. Use this when asked to write to someone."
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
        return f"'{to}' is not a complete address."
    if not body:
        return "The mail has no text."
    ctx.draft(to, subject or "(No Subject)", body)
    return (f"Saved to Drafts: to {to}, subject '{subject or '(No Subject)'}'. "
            "It has not been sent. Open Eyemail, read it, and press Send.")
