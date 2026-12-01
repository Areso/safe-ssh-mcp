# get_crictl_logs

`get_crictl_logs(container_id, lines=200, since=None)`

Gets the last `lines` log lines (stdout and stderr merged) of a SPECIFIC CRI container on a
kubernetes node from a remote Linux host via SSH. Works when the API server is down.

Use get_crictl_ps first to find the container ID. Usually requires root.

Optional since limits them to a time window: '30 min ago', '2 hours ago', '30m', '1h30m'
or an absolute UTC time 'YYYY-MM-DDTHH:MM:SSZ'.

Log lines can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
