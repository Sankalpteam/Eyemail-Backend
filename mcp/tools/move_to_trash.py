"""move_to_trash: tidying that cannot destroy anything."""

TOOL = {
    "name": "move_to_trash",
    "description": (
        "Move one mail to Trash from any folder. Nothing is deleted: Trash is emptied by the "
        "person, and on its own after 30 days."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {"id": {"type": "string", "description": "The mail id."}},
        "required": ["id"],
    },
}


async def run(ctx, args):
    mail_id = str(args.get("id") or "").strip()
    if not mail_id:
        return "Give me the id of the mail."
    if not ctx.move(mail_id, "trash"):
        return f"There is no mail with id {mail_id}."
    return "Moved to Trash. It can still be restored there, and it empties after 30 days."
