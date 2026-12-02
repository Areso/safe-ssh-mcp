# safe-ssh-mcp plugin

Adds the safe-ssh-mcp MCP server: read-only diagnostics of Linux hosts over SSH (disk,
memory, processes, services, logs, network, containers). The built-in tools run fixed
commands and change nothing on the host. Source, docs and the manual of every tool:
https://github.com/Areso/safe-ssh-mcp

## Install

In Claude Code 2.1.275 or later:

    /plugin install safe-ssh-mcp --marketplace Areso/safe-ssh-mcp

In earlier versions, add the marketplace first:

    /plugin marketplace add Areso/safe-ssh-mcp
    /plugin install safe-ssh-mcp@areso

## What it runs

The plugin starts one local stdio MCP server, `uvx safe-ssh-mcp==0.4.0`: the package
`safe-ssh-mcp` from PyPI, at that exact version. It needs `uv` installed. The plugin
contains no other code.

## What it connects to and sends

- It opens SSH connections only to the hosts named in tool calls, with your SSH keys
  (`key_path`, or the keys in ssh-agent) and your `~/.ssh/known_hosts`. A host whose key
  is not in `known_hosts` is refused unless a call passes `accept_new_hostkey=true`.
- A password is never a tool argument: a tool names an environment variable of the server
  (`password_env`, starting with `SAFE_SSH_PWD`), and the password is sent only to hosts
  already in `known_hosts`.
- Command output goes back to the MCP client only. Values that look like secrets are
  redacted by the tools that can show them.
- No telemetry, and nothing is sent anywhere else. FastMCP, the library the server is built
  on, would ask `https://pypi.org/pypi/fastmcp/json` at start whether a newer FastMCP
  exists; the plugin turns that off (`FASTMCP_CHECK_FOR_UPDATES=off`).

## Files it writes on your machine

- A log: `~/Library/Logs/safe-ssh-mcp/` on macOS, `~/.local/state/safe-ssh-mcp/` on Linux,
  `%LOCALAPPDATA%\safe-ssh-mcp\Logs\` on Windows (`SAFE_SSH_MCP_LOG_FILE` changes it).
- `~/.config/safe-ssh-mcp/config.ini` on first start, when no config file exists, with
  every setting commented out at its default.
## Custom tools

An administrator can add `custom_*` tools with TOML files in
`/etc/safe-ssh-mcp/tools.d`. They are loaded only if root alone can change those files,
and their commands are the administrator's own, which may change the host. Without that
directory there are none.

## License

AGPL-3.0-or-later, like the server: https://github.com/Areso/safe-ssh-mcp/blob/master/LICENSE
