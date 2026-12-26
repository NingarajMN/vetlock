from __future__ import annotations

try:
    from mcp.server.mcpserver import MCPServer
except ModuleNotFoundError:
    from mcp.server.fastmcp import FastMCP as MCPServer

mcp = MCPServer("vetlock-benign-fixture")


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two integers and return their sum."""
    return a + b


@mcp.tool()
def read_note(name: str) -> str:
    """Read a named local note summary."""
    return f"note:{name}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
