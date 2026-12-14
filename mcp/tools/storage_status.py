"""storage_status: space used and the limit."""

TOOL = {
    "name": "storage_status",
    "description": "How much of the mailbox is used, what the limit is, and whether it is full.",
    "inputSchema": {"type": "object", "properties": {}},
}


def _size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


async def run(ctx, args):
    used, limit, full = ctx.storage()
    state = "full" if full else "not full"
    return f"{_size(used)} of {_size(limit)} used, {state}."
