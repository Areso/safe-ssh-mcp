# get_systemd_unit_definition

`get_systemd_unit_definition(daemon)`

Gets the definition of a SPECIFIC systemd daemon/service/unit as systemd reads it
(systemctl cat): the unit file and every drop-in override, each after a '# /path' line.

USE THIS TOOL to see how a unit is run: ExecStart=, User=, WorkingDirectory=, Restart=,
StandardOutput= / StandardError= (where the program's output goes when it is not in the
journal), Environment= and EnvironmentFile= (only its path: the file's contents are not
read). A setting that is absent has its systemd default (StandardOutput=journal, Restart=no).

daemon is a unit name such as nginx, sshd.service or user@1000.service: ASCII letters,
digits and . - _ @ : only, starting with a letter or digit, at most 255 characters.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
