"""read_mail: one mail, in full."""

TOOL = {
    "name": "read_mail",
    "description": "Read one mail in full by the id that list_mail or search_mail returned.",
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
    m = ctx.mail(mail_id)
    if not m:
        return f"There is no mail with id {mail_id}."
    body = m.get("body") or "(no text)"
    head = (f"From: {m.get('fromName') or ''} <{m.get('from','')}>\n"
            f"To: {m.get('to','')}\n"
            f"Date: {m.get('createdAt','')}\n"
            f"Subject: {m.get('subject') or '(no subject)'}\n")
    return head + "\n" + body
