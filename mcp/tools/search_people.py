"""search_people: who has written to this person."""

TOOL = {
    "name": "search_people",
    "description": (
        "Find the addresses this mailbox has exchanged mail with, so a question like "
        "'mail from my bank' can name the right sender."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Part of a name or address."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 30},
        },
        "required": ["query"],
    },
}


async def run(ctx, args):
    query = str(args.get("query") or "").strip().lower()
    if not query:
        return "Give me part of a name or address."
    limit = max(1, min(30, int(args.get("limit") or 10)))
    seen = {}
    for mail in ctx.search(query, 60):
        addr = str(mail.get("from") or "").lower()
        if query in addr or query in str(mail.get("fromName") or "").lower():
            seen[addr] = mail.get("fromName") or addr
    if not seen:
        return f"No sender matches '{query}'."
    lines = [f"{len(seen)} sender{'' if len(seen) == 1 else 's'} matching '{query}':"]
    for addr, name in list(seen.items())[:limit]:
        lines.append(f"- {name} <{addr}>")
    return "\n".join(lines)
