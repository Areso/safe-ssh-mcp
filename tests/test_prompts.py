"""MCP prompts: investigations the user starts (Claude Code: /mcp__<server>__<prompt>). Each
renders over MCP and names only tools that exist."""
import asyncio
import re

import pytest
from fastmcp import Client

import mcp_ssh

TOOLS = {t.name for t in asyncio.run(mcp_ssh.mcp.list_tools())}
# The required arguments of each prompt, with a value
PROMPTS = {
    "triage_host": {},
    "disk_full": {},
    "service_down": {"service": "nginx"},
    "slow_host": {},
    "login_audit": {},
    "network_check": {"target_host": "db.example.com", "target_port": "5432"},
}
TOOL_NAME = re.compile(r"\b(?:get|check)_[a-z_]+\b")


def render(name, args):
    async def get():
        async with Client(mcp_ssh.mcp) as client:
            return await client.get_prompt(name, args)
    result = asyncio.run(get())
    assert [m.role for m in result.messages] == ["user"]
    return result.messages[0].content.text


def test_the_prompts_and_their_arguments():
    async def listed():
        async with Client(mcp_ssh.mcp) as client:
            return await client.list_prompts()
    prompts = {p.name: p for p in asyncio.run(listed())}
    assert set(prompts) == set(PROMPTS)
    for name, prompt in prompts.items():
        required = {a.name for a in prompt.arguments if a.required}
        assert required == {"host", "user", *PROMPTS[name]}, name
        assert "key_path" in {a.name for a in prompt.arguments if not a.required}, name
        assert prompt.description, name


@pytest.mark.parametrize("name", sorted(PROMPTS))
def test_renders_with_the_arguments(name):
    args = {"host": "10.0.0.5", "user": "root", **PROMPTS[name]}
    text = render(name, args)
    assert text.startswith("Use the safe-ssh-mcp tools on host 10.0.0.5 as user root. They are read-only")
    assert "If a call fails to connect, report the error; then stop." in text
    for value in PROMPTS[name].values():
        assert value in text
    with_key = render(name, {**args, "key_path": "~/.ssh/id_ed25519"})
    assert with_key.startswith("Use the safe-ssh-mcp tools on host 10.0.0.5 as user root with key_path "
                               "~/.ssh/id_ed25519.")


@pytest.mark.parametrize("name", sorted(PROMPTS))
def test_names_only_tools_that_exist(name):
    named = set(TOOL_NAME.findall(render(name, {"host": "h", "user": "u", **PROMPTS[name]})))
    assert named, name
    assert named <= TOOLS, named - TOOLS


def test_disk_full_path():
    assert "get_disk_usage on /, " in render("disk_full", {"host": "h", "user": "u"})
    assert "get_disk_usage on /var, " in render("disk_full", {"host": "h", "user": "u", "path": "/var"})
