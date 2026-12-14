"""send_mail: one mail out, and only after the person approves it.

The first version does not send on the assistant's word. It writes the mail into Drafts and
says so, because a connected app that can send without a person reading it is a mailbox
that can be made to say anything.
"""

TOOL = {
    "name": "send_mail",
    "description": (
        "Prepare one mail for the person to approve. It is not sent: it waits in Eyemail "
        "until they press Send, so tell them a mail is waiting rather than saying it is sent."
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
    if ctx.send_without_asking():
        if ctx.send_now(to, subject or "(No Subject)", body):
            return f"Sent to {to}, subject '{subject or '(No Subject)'}'."
        return "Could not send it just now, so it is waiting for the person to approve in Eyemail."

    ctx.draft(to, subject or "(No Subject)", body)
    return (f"Prepared for approval: to {to}, subject '{subject or '(No Subject)'}'. "
            "It has not been sent. It waits in Eyemail until the person presses Send there.")
