# get_service_logs_from_journalctl

`get_service_logs_from_journalctl(service, lines=200, since=None)`

Gets recent journald logs for a specific systemd service.

Optional since limits them to a time window: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS' (the last `lines` entries within it are returned).

Log lines can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
