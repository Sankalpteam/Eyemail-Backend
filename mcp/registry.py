"""Finds every tool file and hands back the list.

Adding a tool means adding one file under mcp/tools/. Nothing here changes.
"""

import importlib
import pkgutil


def load_tools():
    """Every module under mcp.tools that declares TOOL and run."""
    from mcp import tools as tools_pkg

    found = []
    for info in pkgutil.iter_modules(tools_pkg.__path__):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"mcp.tools.{info.name}")
        tool = getattr(module, "TOOL", None)
        run = getattr(module, "run", None)
        if isinstance(tool, dict) and callable(run):
            found.append({"name": tool["name"], "description": tool["description"],
                          "inputSchema": tool.get("inputSchema", {"type": "object"}),
                          "run": run})
    found.sort(key=lambda t: t["name"])
    return found
