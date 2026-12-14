"""list_folders: folder names and how many mail each holds."""

TOOL = {
    "name": "list_folders",
    "description": "List the folders of the mailbox with the number of mail in each.",
    "inputSchema": {"type": "object", "properties": {}},
}


async def run(ctx, args):
    counts = ctx.folder_counts()
    if not counts:
        return "The mailbox has no folders yet."
    return "Folders:\n" + "\n".join(f"- {name}: {count}" for name, count in counts.items())
