# get_tcp_connections

`get_tcp_connections(state=None, tcp_port=None, lines=200)`

Lists individual TCP sockets of a remote Linux host via SSH (raw ss -tanp lines: state,
queues, local and peer address:port, process), filtered and capped on the host. Use it to
drill into what get_socket_summary counted: which clients hold the CLOSE-WAIT connections,
which peer the SYN-SENT ones wait for, which ephemeral ports are in TIME-WAIT.

state: one of established, syn-sent, syn-recv, fin-wait-1, fin-wait-2, time-wait,
close-wait, last-ack, closing, listening, or all / None (default: every state).

tcp_port: only sockets whose local OR peer port is this one (1-65535; default: any).

lines: at most this many sockets, 1-1000 (default 200); the header line is kept, and a
last '# showing the first N of M matching sockets' line says when more matched.

A '# no TCP socket matches' line means nothing matched the filter.

Where ss is not installed (e.g. Alpine), the lines are netstat -tanp's, after a
'# ss is not installed' line; state still takes the ss names.

If the login user is not root, runs through sudo -n / doas -n to get the process names of
all sockets; if that is not allowed, runs as the login user after a '# not run as root'
line (other users' sockets then show no process).
