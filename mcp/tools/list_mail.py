"""list_mail: the latest mail in one folder."""

TOOL = {
    "name": "list_mail",
    "description": (
        "List the latest mail in one folder of the signed in Eyemail mailbox. "
        "Returns sender, subject, time, whether it is unread, and the id used by read_mail."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "folder": {"type": "string", "enum": ["inbox", "sent", "drafts", "spam", "trash"],
                       "description": "Which folder. Defaults to inbox."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50,
                      "description": "How many to return. Defaults to 10."},
        },
    },
}


async def run(ctx, args):
    folder = str(args.get("folder") or "inbox").lower()
    if folder not in ("inbox", "sent", "drafts", "spam", "trash"):
        folder = "inbox"
    limit = max(1, min(50, int(args.get("limit") or 10)))
    mails = ctx.mails(folder, limit)
    if not mails:
        return f"No mail in {folder}."
    lines = [f"{len(mails)} mail in {folder}:"]
    for m in mails:
        mark = " (unread)" if not m.get("read") else ""
        lines.append(f"- {m.get('createdAt','')} | {m.get('fromName') or m.get('from','')} | "
                     f"{m.get('subject') or '(no subject)'}{mark} | id {m.get('id','')}")
    return "\n".join(lines)
