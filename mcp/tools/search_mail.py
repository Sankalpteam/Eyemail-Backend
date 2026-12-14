"""search_mail: find mail by words, sender or folder."""

TOOL = {
    "name": "search_mail",
    "description": (
        "Search the mailbox by words in the subject or body, or by the sender's address. "
        "Returns matching mail with the id used by read_mail."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Words to look for, or part of a sender address."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
        "required": ["query"],
    },
}


async def run(ctx, args):
    query = str(args.get("query") or "").strip().lower()
    if not query:
        return "Give me something to search for."
    limit = max(1, min(50, int(args.get("limit") or 10)))
    hits = ctx.search(query, limit)
    if not hits:
        return f"Nothing matches '{query}'."
    lines = [f"{len(hits)} match for '{query}':"]
    for m in hits:
        lines.append(f"- {m.get('createdAt','')} | {m.get('fromName') or m.get('from','')} | "
                     f"{m.get('subject') or '(no subject)'} | id {m.get('id','')}")
    return "\n".join(lines)
