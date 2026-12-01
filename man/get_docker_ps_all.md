# get_docker_ps_all

`get_docker_ps_all()`

Collects docker ps --all output from a remote Linux host via SSH
When the login user cannot reach the docker daemon (not root, not in the docker group),
the command is run through passwordless sudo or doas (sudo -n / doas -n).
