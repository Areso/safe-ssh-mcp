# get_ip_neigh

`get_ip_neigh(details=False)`

Lists the neighbor (ARP / NDP) table of a remote Linux host via SSH, like arp -a
(ip -4 neigh show, ip -6 neigh show): each neighbor's IP, interface, MAC (lladdr), the
`router` flag and its state. REACHABLE / STALE: the neighbor answered; FAILED /
INCOMPLETE: an address that does not answer ARP (a gateway that is gone, a wrong VLAN);
PERMANENT: a static entry. Reads the kernel's table only: it sends nothing on the network.

details=True (ip -s neigh) adds 'used A/B/C' to each entry: seconds since it was last
used / confirmed / updated, which tells a STALE entry seen a minute ago from a long-dead one.

Where ip neigh is not available, the output starts with a '# ip neigh is not available'
line and lists /proc/net/arp instead (IPv4 only, no timers).
