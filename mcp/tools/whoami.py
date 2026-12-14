"""whoami: the person this address belongs to, and nothing more than that."""

TOOL = {
    "name": "whoami",
    "description": (
        "The mailbox this connection belongs to: name, address, plan, and how much space is "
        "used and allowed. Use it before answering anything about the account."
    ),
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
    p = ctx.profile()
    return (f"Name: {p.get('name') or '(not set)'}\n"
            f"Address: {p.get('email','')}\n"
            f"Plan: {p.get('plan','free')}\n"
            f"Space: {_size(p.get('usedBytes'))} of {_size(p.get('limitBytes'))}")
