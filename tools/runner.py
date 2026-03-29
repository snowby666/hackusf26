import logging
from tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)

_registry: dict[str, BaseTool] = {}


def register_tool(tool: BaseTool):
    _registry[tool.name] = tool


def get_tool(name: str) -> BaseTool | None:
    return _registry.get(name)


def list_tools() -> list[str]:
    return list(_registry.keys())


async def run_tool(name: str, args: dict) -> ToolResult:
    tool = get_tool(name)
    if tool is None:
        return ToolResult(name, args, "", "", -1, 0, False, f"Unknown tool: {name}")

    logger.info(f"Running tool: {name} with args: {args}")
    result = await tool.run(args)
    logger.info(f"Tool {name} completed in {result.runtime_ms}ms (exit: {result.exit_code})")
    return result
