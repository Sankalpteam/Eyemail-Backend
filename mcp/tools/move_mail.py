"""move_mail: put a mail in a folder, never out of existence."""

TOOL = {
    "name": "move_mail",
    "description": (
        "Move one mail to inbox, spam, drafts or trash. It cannot delete anything: deleting "
        "is the person's own action in the mailbox."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "folder": {"type": "string", "enum": ["inbox", "spam", "drafts", "trash"]},
        },
        "required": ["id", "folder"],
    },
}


async def run(ctx, args):
    mail_id = str(args.get("id") or "").strip()
    folder = str(args.get("folder") or "").strip().lower()
    if not mail_id or folder not in ("inbox", "spam", "drafts", "trash"):
        return "Give me a mail id and one of: inbox, spam, drafts, trash."
    if not ctx.move(mail_id, folder):
        return f"There is no mail with id {mail_id}."
    return f"Moved to {folder}."
