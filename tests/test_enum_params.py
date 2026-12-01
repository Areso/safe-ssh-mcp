"""Enum parameters of the built-in tools (decision_records/case_insensitive_enums.md): the tool
schema shows the values, and any case of a value sends the same command as the value itself,
through MCP and in a direct call alike. A value outside the list never reaches the host."""
import asyncio
import typing

import pytest
from fastmcp.exceptions import ValidationError
from pydantic import BeforeValidator

import mcp_ssh

BASE = {"host": "h", "user": "u"}

# tool, parameter, the values in the schema, the default, other arguments the call needs
ENUMS = [
    ("check_http", "scheme", ["http", "https"], "https", {"target_host": "example.com"}),
    ("get_coredumps", "command", ["list", "info"], "list", {}),
    ("get_dns_lookup", "record_type",
     ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA"], "A",
     {"name": "example.com", "use_dig": True}),
    ("get_tcp_connections", "state",
     ["all", "established", "syn-sent", "syn-recv", "fin-wait-1", "fin-wait-2", "time-wait",
      "close-wait", "last-ack", "closing", "listening"], None, {}),
]
IDS = [f"{tool}.{param}" for tool, param, *_ in ENUMS]

# (tool, parameter, value) for every value of every enum
VALUES = [(tool, param, value, extra) for tool, param, values, _, extra in ENUMS for value in values]


def built_in_tools():
    return {t.name: getattr(mcp_ssh, t.name) for t in asyncio.run(mcp_ssh.mcp.list_tools())}


def call_through_mcp(tool, args):
    return asyncio.run(mcp_ssh.mcp.call_tool(tool, args))


def sent_command(mock, call):
    """The command the call hands to run_ssh_command."""
    mock.reset_mock()
    call()
    mock.assert_called_once()
    return mock.call_args.args[2]


@pytest.mark.parametrize("tool, param, values, default, extra", ENUMS, ids=IDS)
def test_schema_shows_the_values(tool, param, values, default, extra):
    schema = {t.name: t for t in asyncio.run(mcp_ssh.mcp.list_tools())}[tool].parameters
    prop = schema["properties"][param]
    # an Optional enum is anyOf: [the enum, null]
    enum = next(p for p in prop.get("anyOf", [prop]) if "enum" in p)
    assert (enum["enum"], enum["type"]) == (values, "string")
    assert prop["default"] == default


@pytest.mark.parametrize("tool, param, value, extra", VALUES,
                         ids=[f"{t}.{p}={v}" for t, p, v, _ in VALUES])
def test_any_case_sends_the_same_command(mock_run_ssh_command, tool, param, value, extra):
    fn = getattr(mcp_ssh, tool)
    expected = sent_command(mock_run_ssh_command, lambda: fn(**BASE, **extra, **{param: value}))
    for spelling in {value.upper(), value.lower(), value.capitalize()}:
        args = {**BASE, **extra, param: spelling}
        assert sent_command(mock_run_ssh_command, lambda: call_through_mcp(tool, args)) == expected, spelling
        assert sent_command(mock_run_ssh_command, lambda: fn(**args)) == expected, spelling


@pytest.mark.parametrize("bad", ["bogus", "", "list; id", "https://x", 1, True, ["a"]])
@pytest.mark.parametrize("tool, param, values, default, extra", ENUMS, ids=IDS)
def test_value_outside_the_list_never_reaches_the_host(mock_run_ssh_command, tool, param, values,
                                                        default, extra, bad):
    args = {**BASE, **extra, param: bad}
    with pytest.raises(ValidationError):
        call_through_mcp(tool, args)
    assert getattr(mcp_ssh, tool)(**args)["ok"] is False
    mock_run_ssh_command.assert_not_called()


def test_record_type_keeps_its_spaces_rule(mock_run_ssh_command):
    """normalize_dns_record_type strips spaces around the value; the schema path does the same."""
    args = {**BASE, "name": "example.com", "use_dig": True}
    expected = sent_command(mock_run_ssh_command, lambda: mcp_ssh.get_dns_lookup(**args, record_type="MX"))
    assert sent_command(mock_run_ssh_command,
                        lambda: call_through_mcp("get_dns_lookup", {**args, "record_type": " mx "})) == expected


def test_tcp_state_enum_is_all_and_the_tcp_states():
    assert mcp_ssh.enum_values(mcp_ssh.TcpState) == ("all", *mcp_ssh.TCP_STATES)


def enum_parameters():
    """{"tool.param": its type hint} for every built-in tool parameter whose type is, or wraps,
    a Literal (Optional unwrapped)."""
    found = {}
    for name, fn in built_in_tools().items():
        for param, hint in typing.get_type_hints(fn, include_extras=True).items():
            options = typing.get_args(hint) if typing.get_origin(hint) is typing.Union else (hint,)
            for option in options:
                inner = typing.get_args(option)[0] if typing.get_origin(option) is typing.Annotated else option
                if typing.get_origin(inner) is typing.Literal:
                    found[f"{name}.{param}"] = option
    return found


def test_every_enum_parameter_is_case_insensitive_and_tested_here():
    found = enum_parameters()
    assert sorted(found) == sorted(IDS)
    for name, option in found.items():
        assert typing.get_origin(option) is typing.Annotated, f"{name}: a bare Literal"
        assert any(isinstance(m, BeforeValidator) for m in option.__metadata__), name
