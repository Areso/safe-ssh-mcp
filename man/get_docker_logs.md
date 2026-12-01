# get_docker_logs

`get_docker_logs(container, lines=200, since=None)`

Gets the last `lines` log lines (stdout and stderr merged) of a SPECIFIC docker container,
given by name or ID, from a remote Linux host via SSH. Works for stopped containers too.

Use get_docker_ps_all first to find container names.

Optional since limits them to a time window: '30 min ago', '2 hours ago', '30m', '1h30m'
or 'YYYY-MM-DD HH:MM:SS' ('today' and 'yesterday' are not supported here).

When the login user cannot reach the docker daemon (not root, not in the docker group),
the command is run through passwordless sudo or doas (sudo -n / doas -n).

Log lines can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
