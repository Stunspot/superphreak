"""MCP server adapter (`superphreak mcp`) with tool families, compact schemas, and guided prompts."""

from .catalog import TOOL_FAMILIES, get_tool_catalog, handle_tool_call

__all__ = ["TOOL_FAMILIES", "get_tool_catalog", "handle_tool_call"]
