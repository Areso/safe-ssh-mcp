# Tool manual

One page per tool, `man/<tool>.md`: what the tool's short description leaves out (output
format, fallbacks, limits). The server also serves each page as the MCP resource
`man://<tool>`, and this one as `man://README`; `safe-ssh-mcp --man <tool>` prints it.
The index with the short descriptions is
[tools.md](https://github.com/Areso/safe-ssh-mcp/blob/master/tools.md). This page covers
what all tools share.

## Common parameters

Every tool takes these besides its own (they are left out of the synopsis on each page):

- `host`, `user`, `port` (default 22): the SSH connection to the machine the tool runs on.
- `password_env`: the NAME of an environment variable of the server that holds the SSH
  password (`SAFE_SSH_PWD`, `SAFE_SSH_PWD_PROD`, ...: it must start with `SAFE_SSH_PWD`),
  never the password itself. Sent only to a host already in `known_hosts`.
- `key_path`: the private key to log in with. See [Means of connection](https://github.com/Areso/safe-ssh-mcp/blob/master/README.md#means-of-connection).
- `timeout`: seconds, 1-360, default 60. The command is stopped on the host when it runs
  longer, and the result says so (`timed_out`).
- `accept_new_hostkey`: by default a host whose key is not in `~/.ssh/known_hosts` is
  refused; `true` accepts an unknown key for this connection. A key that differs from the
  known one is refused either way.

## Result

```
{"ok": true, "host": "...", "collected_at_utc": "...",
 "data": {"command": "...", "exit_code": 0, "stdout": "...", "stderr": "..."}}
```

`ok` is true when the command exited with a code that counts as success (0 for most
tools). A failed call has `"ok": false` and an `error`. Lines in `stdout` that start with
`#` are added by the tool (a fallback it used, a cap it applied, a total); they describe
the rest of the output.

## Running as root

Tools that need root, or parts of a tool that do, run through `sudo -n` or `doas -n` when
the login user is not root: passwordless only, nothing prompts. If neither is allowed,
most of them run as the login user after a `# not run as root` line and show what that
user can see. Why: [decision_records/as_root.md](https://github.com/Areso/safe-ssh-mcp/blob/master/decision_records/as_root.md).

## Redaction

Tools whose output can hold secrets (command lines, logs, crontabs, mount options, unit
files) replace values that look like secrets (passwords, tokens, keys, credentials in
URLs) by `<redacted>` before the output is returned; the `redaction` field of the result
says how many. It is pattern-based: a secret in an unusual form may still be shown, and a
harmless value that looks like one may be hidden. What is caught:
[decision_records/redact_secrets.md](https://github.com/Areso/safe-ssh-mcp/blob/master/decision_records/redact_secrets.md).

## Hosts without the usual programs

Where a program is missing (Alpine and other minimal hosts: no `ss`, `lsblk`, `lscpu`,
sysstat, ...), most tools fall back to `/proc` and `/sys` or a BusyBox variant, and say so
in a first `#` line. Each tool's page says what changes.
