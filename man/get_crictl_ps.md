# get_crictl_ps

`get_crictl_ps()`

Collects crictl ps --all output (all CRI containers on a kubernetes node, including exited ones:
container ID, image, state, name, attempt, pod) from a remote Linux host via SSH.

Usually requires root.
