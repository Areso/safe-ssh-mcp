# get_docker_stats

`get_docker_stats()`

Collects a one-shot docker stats snapshot from a remote Linux host via SSH:
CPU %, memory usage/limit, network and block I/O, PIDs for every RUNNING container.

When the login user cannot reach the docker daemon (not root, not in the docker group),
the command is run through passwordless sudo or doas (sudo -n / doas -n).
