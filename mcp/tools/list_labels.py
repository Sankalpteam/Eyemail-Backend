"""list_labels: the names the person keeps."""

TOOL = {
    "name": "list_labels",
    "description": "The labels this mailbox uses, so a mail can be given one that already exists.",
    "inputSchema": {"type": "object", "properties": {}},
}


async def run(ctx, args):
    labels = ctx.labels()
    if not labels:
        return "No labels yet."
    return "Labels:\n" + "\n".join(f"- {name}" for name in labels)
