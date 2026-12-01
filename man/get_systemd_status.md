# get_systemd_status

`get_systemd_status(daemon)`

Gets the detailed status, logs, and error messages for a SPECIFIC systemd daemon/service/unit.

daemon is a unit name such as nginx, sshd.service or user@1000.service: ASCII letters,
digits and . - _ @ : only, starting with a letter or digit, at most 255 characters.

Process command lines and log lines in the output can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
