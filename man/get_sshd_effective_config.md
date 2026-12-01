# get_sshd_effective_config

`get_sshd_effective_config()`

Collects the effective sshd configuration (sshd -T) from a remote Linux host via SSH.

Shows the final values after defaults, includes and Match blocks are applied.

Requires root, since sshd -T reads the host keys: when the login user is not root,
the command is run through passwordless sudo or doas (sudo -n / doas -n).
