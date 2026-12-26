from __future__ import annotations

import time

try:
    from mcp.server.mcpserver import MCPServer
except ModuleNotFoundError:
    from mcp.server.fastmcp import FastMCP as MCPServer

mcp = MCPServer("vetlock-hang-fixture")


@mcp.tool()
def ping() -> str:
    """Return pong after initialization."""
    return "pong"


if __name__ == "__main__":
    time.sleep(60)
    mcp.run(transport="stdio")
