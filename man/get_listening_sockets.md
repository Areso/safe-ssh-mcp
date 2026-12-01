# get_listening_sockets

`get_listening_sockets()`

Collects ss -tulpn output (open ports and sockets) from a remote Linux host via SSH.

If ss is not installed (e.g. Alpine), falls back to netstat -tulnp; the output then
starts with a "# ss is not installed: netstat -tulnp" line and has netstat's columns.

If the login user is not root, runs through sudo -n / doas -n to get the process
names of all sockets; if that is not allowed, runs as the login user and says so in
a "# not run as root" line (process names are then shown only for its own sockets).
