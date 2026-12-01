# Security Policy

## Supported versions

safe-ssh-mcp is pre-1.0. Security fixes go into the latest release only.

## Reporting a vulnerability

Please do not open a public issue or discussion for a vulnerability.

Report it privately through
[GitHub Security Advisories](https://github.com/Areso/safe-ssh-mcp/security/advisories/new)
("Report a vulnerability"), or by email to returnstrike@yandex.com.

Include, as far as you can:

- the safe-ssh-mcp version (`pip show safe-ssh-mcp`) and the transport (`stdio`,
  `sse`, `streamable-http`);
- the tool and the exact arguments that trigger it;
- the remote distro and version, and whether the login user is root;
- what happened, and what you expected.

Do not include real secrets, private keys or other people's hosts in the report. A
disposable VM is enough to reproduce almost anything here.

What to expect:

- an acknowledgement within 7 days;
- a first assessment (accepted, needs more information, or not a vulnerability) within
  14 days;
- for an accepted report, a fixed release, then a public advisory and a CHANGELOG entry
  that credits you, unless you prefer not to be named.

## What counts as a vulnerability

The server's promise is that the remote host stays as it was: tools are read-only, and
their commands and data sources are fixed in the code. A report is in scope when it
breaks that promise, for example:

- **Command injection**: any tool argument that gets past its validator (`is_valid_*`,
  the path checks) and runs something other than the tool's own command.
- **A write to the remote host**: any tool that creates, changes or deletes a file,
  restarts or signals a process other than its own command (the time limit stops only
  what the tool itself started), or changes system state, with any arguments.
- **An arbitrary file read**: any way to make a tool return the contents of a file the
  caller chooses (see [decision_records/no_arbitrary_file_read.md](decision_records/no_arbitrary_file_read.md)).
- **Escalation beyond the list**: a tool that runs as root through `sudo -n` / `doas -n`
  without being on the list in [decision_records/as_root.md](decision_records/as_root.md),
  or runs more than its own command as root.
- **Load left behind**: a command that keeps running on the host after its time limit
  (see [decision_records/remote_timeout.md](decision_records/remote_timeout.md)).
- **SSH trust**: connecting to a host whose key is unknown or changed without
  `accept_new_hostkey=True`, or leaking the SSH password, key passphrase or key material
  into tool output or logs.

## What does not count

These are known, documented limits. Please report them as ordinary issues, if at all:

- **Redaction misses.** Secret redaction is best-effort and pattern-based
  ([decision_records/redact_secrets.md](decision_records/redact_secrets.md)). A secret
  format it does not catch, or a process or container environment that shows up where
  the decision records say it is redacted, is a bug worth reporting: open an issue with a
  fake value of the same shape, never the real one.
- **The HTTP transports have no authentication.** This is by design: `sse` and
  `streamable-http` bind to `127.0.0.1` and are meant to run behind a reverse proxy that
  handles authentication and TLS. Exposing them directly to a network is a deployment
  error, not a vulnerability.
- **What the remote host says.** Tool output comes from the host and is untrusted data
  for the model. A compromised host can return misleading output or text that tries to
  instruct the model (prompt injection); the server cannot prevent that.
- **What the caller is allowed to see.** Whoever can call the server gets the use of its
  SSH credentials on the hosts it can reach, within the fixed tool list. Restricting which
  hosts and users are reachable is up to the operator (SSH keys, accounts, sudoers).
- **Custom tools.** A `custom_*` tool runs a command the operator wrote in
  `/etc/safe-ssh-mcp/tools.d/`; what it does is the operator's choice. In scope: loading a
  file that someone other than root could change, a parameter value that gets past its type
  check, or a custom tool that replaces a built-in one
  (see [decision_records/custom_tools.md](decision_records/custom_tools.md)).
- Vulnerabilities in dependencies (paramiko, fastmcp) that safe-ssh-mcp does not make
  reachable. Report those upstream; do tell us if a dependency bump is needed.

## Threat model

The server assumes that the model calling it may be wrong, misled by what a host returns,
or hostile. It protects the state of the remote host. It does not stop such a caller from
learning about the machines and networks it can reach. These are accepted risks:

- **The MCP host's own files and network.** `key_path` is any local path, and the error
  for a missing file tells the caller whether a file exists (its contents are not
  returned). `host` and `port` are any address: a refused connection, a timeout or a
  missing SSH banner tells the caller whether a port is closed, filtered or open, on
  `127.0.0.1` and the local network too.
- **Which keys are offered.** In `ENV_VAR` mode paramiko also offers the default keys in
  `~/.ssh/`; in `KEYCHAIN` mode, every key loaded in ssh-agent. An SSH server the caller
  picks learns their public keys, not the private keys. Host-key checking limits logins
  to hosts in `known_hosts`, but `accept_new_hostkey` is a tool argument, so the model can
  lift that limit.
- **The remote host's network.** `check_tcp_connect` probes any host and port,
  `check_http` tells which paths answer behind it, `get_dns_lookup` resolves any name, and
  the route, socket, connection and neighbor tools show the host's peers. A hostile caller
  can map what the remote host can reach, one call at a time. Limit that on the remote host
  (egress rules), not in the server.
- **What a GET does.** `check_http` sends one GET request (no query string, no redirects
  followed, the body discarded) to any address, `localhost` included. The remote host stays
  as it was, but an app that changes state on a GET will do so. What a GET does on your
  apps is up to you.

## Hardening advice

- Log in as an unprivileged user. The tools listed in
  [decision_records/as_root.md](decision_records/as_root.md) escalate with
  `sudo -n` / `doas -n`. Without passwordless sudo or doas they fail, or fall back to the
  login user and say so in a note, so you can skip escalation entirely. Some of them run a
  script through `sh -c`, and the docker tools run `docker` as root, so a sudoers rule that
  allows them is close to full root; it is not a narrow allowlist.
- Prefer `stdio`. If you use an HTTP transport, keep it on `127.0.0.1` behind an
  authenticating proxy.
- Prefer key authentication with `ssh_key_passphrase_method=KEYCHAIN` (ssh-agent). Tools
  never take a password, only `password_env`, the name of an environment variable of the
  server that holds it (it must start with `SAFE_SSH_PWD`), and send it only to hosts
  already in `known_hosts`. The agent picks the name, so it can send any of your
  `SAFE_SSH_PWD*` passwords to any of those hosts; set `allow_password_env=false` if you
  use none.
- Keep `accept_new_hostkey` off and add host keys to `known_hosts` yourself.
- Remember that tool output goes to the model provider. Redaction lowers the risk; it does
  not remove it.
