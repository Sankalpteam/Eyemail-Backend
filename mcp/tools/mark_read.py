"""mark_read: read or unread, one mail or several."""

TOOL = {
    "name": "mark_read",
    "description": "Mark one or more mails as read, or as unread.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "ids": {"type": "array", "items": {"type": "string"}, "description": "Mail ids."},
            "read": {"type": "boolean", "description": "True marks read, false marks unread."},
        },
        "required": ["ids"],
    },
}


async def run(ctx, args):
    ids = [str(x).strip() for x in (args.get("ids") or []) if str(x).strip()]
    if not ids:
        return "Give me at least one mail id."
    read = bool(args.get("read", True))
    changed = ctx.set_read(ids[:50], read)
    word = "read" if read else "unread"
    return f"Marked {changed} mail{'' if changed == 1 else 's'} as {word}."
