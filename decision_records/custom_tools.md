# Custom tools: operator-defined TOML files that only root can change

Date: 2026-11-29
Status: accepted

## Decision

The operator can add tools without forking the package: the server reads TOML files from
`/etc/safe-ssh-mcp/tools.d/*.toml` once, at startup, and registers each tool in them as
`custom_<name>`.

A file is loaded only when nobody but root can change it, checked like OpenSSH's
`StrictModes` checks `authorized_keys`:

- the directory, after resolving symlinks, and every directory above it up to `/` are
  owned by root and not writable by their group or by others;
- the file is a regular file (not a symlink, not a FIFO), owned by root, not writable by its
  group or others, and at most 1 MB. It is checked on the open file descriptor, so the file
  checked is the file read;
- when the server does not run as root, its user must not be able to write any of them
  (`access(2)`), which catches an ACL the mode bits do not show.

If the directory fails, nothing is loaded. A file with any problem (ownership, mode, TOML
syntax, an unknown key, a bad parameter, a name already used in an earlier file) is
skipped whole, and the other files are still loaded. Each problem goes to the log and to
stderr. A missing directory is not a problem. The path is fixed: no flag, environment
variable or config key changes it or turns the checks off. Not supported on Windows.

What a tool can be:

- `command`: a shell command written by the operator. It runs like a built-in tool's
  command: through `run_ssh_command`, so under the remote time limit
  ([remote_timeout.md](remote_timeout.md)), with the usual SSH parameters.
- Parameters: `{{name}}` in the command, of three types only: `int` (with `min` and
  `max`), `enum` (a list of values) and `name` (ASCII letters, digits and `. _ @ : + -`,
  starting with a letter or digit, so never an option). Every value is built only from
  characters in `shlex.quote`'s safe set, so a placeholder means the same inside quotes
  and out, and the value is shell-quoted anyway. Each declared parameter must be used and
  each placeholder declared; a parameter cannot take an SSH parameter's name.
- `as_root = true` sets `$AS_ROOT` (`sudo -n`, `doas -n`, or nothing when already root,
  see [as_root.md](as_root.md)), and the command must use it; without the flag the command
  may not mention it.
- `redact` (default true) runs the output through `redact_secrets`
  ([redact_secrets.md](redact_secrets.md)).
- `ok_exit_codes` (default `[0]`) and `timeout` (the default of the tool's `timeout`).
- The description shown to the model gets the parameters' rules, the command, and a line
  saying the tool is operator-defined, from which file.

See "Custom tools" in README.md and `examples/tools.d/postgres.toml`.

## Why

Users install the package from PyPI and want more commands for their own work (a DBA wants
PostgreSQL tools) without a fork. The danger is not the extra commands, which are the
operator's choice, but who adds them: a coding agent (Claude Code, Codex, ...) that can
write files as the user could otherwise give itself new commands on every host the server
reaches, on the fly.

So writing a pack and switching it on are separated. Anyone, an agent included, may draft
a file; only someone with root on the MCP host can put it where it is loaded. Agents
normally have no sudo password, so this is a step a person takes. Of the options
considered (below), it is the simplest that draws that line for stdio.

- A path the user can write (`~/.config/...`) gives no line at all. Checking only the file
  is not enough either: a root-owned file in a user-owned directory can be renamed away
  and replaced, hence the check of every directory above it.
- A file is used whole or not at all, so a pack never half-loads.
- Read at startup only: the tool list does not change while the server runs, and nothing
  the server exposes writes to the directory.
- TOML, not Python plugins: a declarative command keeps quoting, validation, the time limit
  and redaction in the server. A Python plugin would be arbitrary code inside the server,
  the same as a fork.
- Fixed parameter types instead of operator regexes: a regex that lets a quote or `$`
  through would make the placeholder's quoting context matter; the three types cannot.
- The `custom_` prefix: a custom tool can never shadow or replace a built-in one, and the
  model can tell them apart.

## Limits

- The check stops an agent from adding tools by dropping a file. It does not stop an agent
  that runs as the same user from tampering on purpose: patching the installed package (a
  `uv tool` / `uvx` venv belongs to the user) or editing the MCP client's config to start
  something else. An agent with a shell and the user's SSH key can also run `ssh` itself
  and bypass the server. Only running the server as another OS user closes those.
- Root on the MCP host, or passwordless sudo for the agent, defeats it.
- Custom tools are outside the server's promises ([SECURITY.md](../SECURITY.md)): their
  commands are not reviewed, may write, may read any file, and may run as root. That is the
  operator's choice, made with root. So they do not get the `readOnlyHint` annotation that
  every built-in tool has.

## Options for later

In order of effort:

1. Hash pinning: packs live anywhere (a cloned repo), and a root-owned list holds
   `name = sha256`; any change to a pack drops it until it is trusted again.
2. Git commit pinning: the list holds a repo and a commit, read with `git show`.
3. Signed packs: `ssh-keygen -Y verify` against a root-owned `allowed_signers`, for teams.
4. MCP elicitation: the client asks the person when a new pack shows up (client-dependent).
5. The server as a separate OS user (`sudo -n -u safessh ...` in the client config): also
   keeps the agent away from the package and the SSH keys.

## Where

- `CUSTOM_TOOLS_DIR`, `untrusted_path_error`, `read_trusted_file`, `parse_custom_tools`,
  `make_custom_tool`, `load_custom_tools`, `register_custom_tools` in `mcp_ssh.py`
  (called from `main`).
- `tests/test_custom_tools.py`.
