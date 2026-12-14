"""label_mail: one label on one mail."""

TOOL = {
    "name": "label_mail",
    "description": "Put a label on a mail. The label is created if it does not exist yet.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "label": {"type": "string", "description": "The label name."},
        },
        "required": ["id", "label"],
    },
}


async def run(ctx, args):
    mail_id = str(args.get("id") or "").strip()
    label = str(args.get("label") or "").strip()[:30]
    if not mail_id or not label:
        return "Give me a mail id and a label name."
    if not ctx.add_label(mail_id, label):
        return f"There is no mail with id {mail_id}."
    return f"Labelled it '{label}'."
