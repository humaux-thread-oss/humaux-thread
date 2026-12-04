import asyncio
import json
import logging
import sys

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError


async def main():
    args = json.load(sys.stdin)
    headers = {"Authorization": f"Bearer {args['token']}"}
    async with httpx2.AsyncClient(headers=headers, trust_env=False) as http:
        client = Client(
            streamable_http_client(args["url"], http_client=http),
            mode="legacy" if args["legacy"] else "auto",
        )
        async with asyncio.timeout(20):
            try:
                async with client:
                    return await receipt(client, args["calls"])
            except BaseExceptionGroup as error:
                errors = error.exceptions
                while len(errors) == 1 and isinstance(errors[0], BaseExceptionGroup):
                    errors = errors[0].exceptions
                if len(errors) != 1 or not isinstance(errors[0], MCPError) or not args["expired"]:
                    raise
                return {"handshake": {"rejected": True}}


async def receipt(client, calls):
    assert client.server_capabilities.tools is not None
    tools = await client.list_tools()
    assert tools.next_cursor is None
    observed = []
    for name, arguments in calls:
        try:
            result = await client.call_tool(name, arguments)
        except MCPError:
            observed.append({"rejected": True})
        else:
            observed.append({
                "isError": result.is_error or False,
                "structuredContent": result.structured_content,
            })
    return {
        "handshake": [client.protocol_version],
        "tools": [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools.tools],
        "calls": observed,
    }


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(asyncio.run(main())))
    except Exception:
        sys.exit("Python SDK handshake, list or call assertion failed")
