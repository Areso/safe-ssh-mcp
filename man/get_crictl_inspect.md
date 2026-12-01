# get_crictl_inspect

`get_crictl_inspect(container_id)`

Inspects a SPECIFIC CRI container (crictl inspect, JSON) on a kubernetes node from a remote
Linux host via SSH: state, exit code and reason, timestamps, image, mounts, log path, pid
and the runtime spec. Use get_crictl_ps first to find the container ID. Usually requires root.

Values of environment variables are replaced by '\<redacted>'; their names are kept.
