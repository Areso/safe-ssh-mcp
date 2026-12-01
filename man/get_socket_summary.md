# get_socket_summary

`get_socket_summary(top=20)`

Summarizes the TCP connections of a remote Linux host via SSH, as counts, so the output
stays small however many sockets the host has. Use it for connection leaks (many
CLOSE-WAIT on one process), ephemeral port exhaustion (thousands of TIME-WAIT), a dead
upstream (SYN-SENT to one peer), SYN floods (SYN-RECV on a listening port), a full
connection pool (ESTAB count to a DB port) or who is hammering the host (top peers).

Sections:

1. '== ss -s': kernel totals per protocol (TCP, UDP, RAW) and TCP state counters.
2. TCP sockets counted by state (LISTEN, ESTAB, TIME-WAIT, ...).
3. Connections counted by state, direction, port and process, top `top` groups. 'in'
   means the local port is a listening port (shown as ':PORT'); 'out' shows the peer
   address:port. Listening sockets themselves are only counted: see get_listening_sockets.
4. Peer addresses of ESTAB connections, top `top`.

top: how many rows sections 3 and 4 show, 1-200 (default 20).

Where ss is not installed (e.g. Alpine), counts netstat -tanp instead, after a
'# ss is not installed' line, and section 1 is missing.

If the login user is not root, runs through sudo -n / doas -n to get the process names of
all sockets; if that is not allowed, runs as the login user after a '# not run as root'
line (other users' sockets then show process '-').
