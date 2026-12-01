# check_tcp_connect

`check_tcp_connect(target_host, target_port)`

Checks FROM a remote Linux host (reached via SSH) whether a TCP connection to
target_host:target_port can be opened (nc -vz). USE THIS TOOL to tell whether a service
(database, API, another server) is reachable from that host.

target_host is a hostname or an IPv4/IPv6 address, target_port is 1-65535. Do not confuse
them with host/port, which are the SSH connection to the machine the check runs on.

Only the connection is opened and closed, no data is sent. One port per call.

ok=True means the port accepted the connection. Otherwise nc's message tells why:

- 'Connection refused': the target is reachable but nothing listens on the port.
- 'timed out': no answer in 3 seconds, usually a firewall or a routing problem.
- a name resolution error: check the name with get_dns_lookup.

Fails with exit code 127 if nc is not installed on the host.
