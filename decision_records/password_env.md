# password_env: the name of a variable, not the password

Since 0.4.0 tools take `password_env`, the name of an environment variable of the server
that holds the SSH password, instead of `password`. `password_from_env` in `mcp_ssh.py`
resolves it for every tool in `run_ssh_command`.

## 1. The password does not pass through the model

Why: the model writes every tool argument itself, so a `password` argument sat in its
context, in the provider's logs and in the client's transcript and tool-call logs (a review
finding). A variable name is harmless in all of them. The value is set where the server is
started, as `SSH_KEY_PASSPHRASE` already was.

Rejected: keeping `password` next to `password_env`. The leak stays for whoever uses it,
and a client that still passes it now gets a validation error instead of a silent change.

## 2. Only to a host already in known_hosts, and no setting changes that

Why: password authentication sends the password itself to the server, and the agent
chooses `host`. With `accept_new_hostkey=True`, an agent steered by a prompt injection
could send the password to a host of its choosing. So `password_env` with
`accept_new_hostkey=True` is refused before connecting, and without it an unknown host
fails the host key check, which comes before authentication. It is not configurable: an
option to allow it would be the hole itself.

## 3. Only variables named SAFE_SSH_PWD...

`password_env` must start with `SAFE_SSH_PWD` (`SAFE_SSH_PWD` alone, `SAFE_SSH_PWD_PROD`,
`SAFE_SSH_PWD2`; then letters, digits and `_`), in that case.

Why: the agent picks the name. With any name allowed it could send any variable of the
server's environment (`AWS_SECRET_ACCESS_KEY`, `SSH_KEY_PASSPHRASE`, an API token the
client passes to every server) as a password to a host in `known_hosts`, where that host's
sshd, or whoever controls it, receives it. The prefix limits that to the variables the
operator set for this purpose.

Still open: the agent can send any `SAFE_SSH_PWD*` password to any host in `known_hosts`,
not only to the one it belongs to. Accepted for now: those hosts are the operator's own. A
root-only mapping `user@host = VAR` in `/etc/safe-ssh-mcp/` would take the choice of secret
and host away from the agent.

## 4. On by default; allow_password_env=false turns it off

Why: password login worked before 0.4.0, and renaming the argument already breaks clients
that pass `password`; turning it off by default would break the rest. A missing config
file or a missing setting means on. The value is strict (`true` or `false`); anything else
stops the server, so a typo cannot leave it in a state nobody chose. Set to `false` in
`/etc/safe-ssh-mcp/config.ini`, it sticks: then the files the user, and so the agent, can
write are not read ([config_sources.md](config_sources.md)).

## 5. Errors say what to do, never the value

Each refusal is an `ok: false` result the agent can act on: use key authentication, add
the host key to `known_hosts`, or set the variable and restart the server. No error holds
the variable's value or name, and an unset variable gives the same error as an empty one.
