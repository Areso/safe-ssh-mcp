# get_docker_inspect

`get_docker_inspect(container)`

Inspects a SPECIFIC docker container, given by name or ID, on a remote Linux host via SSH.

Returns a curated subset of docker inspect: image, entrypoint/cmd, state (status, exit code,
OOMKilled, start/finish time, health check log), restart count and policy, memory/CPU limits,
networks, ports, mounts and log driver. Environment variables are NOT returned.

When the login user cannot reach the docker daemon (not root, not in the docker group),
the command is run through passwordless sudo or doas (sudo -n / doas -n).

The entrypoint/cmd can hold secrets.

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
