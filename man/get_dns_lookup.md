# get_dns_lookup

`get_dns_lookup(name, use_dig=False, record_type='A', server=None)`

Resolves a hostname (or reverse-resolves an IP address) ON a remote Linux host via SSH,
and prints its /etc/resolv.conf. USE THIS TOOL to check what a name resolves to from that host.

By default uses getent, which resolves exactly like applications on the host do
(/etc/hosts, nsswitch.conf, then DNS). A name that does not resolve gives exit code 2.

use_dig=True queries the DNS servers directly with dig (bypassing /etc/hosts) and returns the
full answer: status (NOERROR, NXDOMAIN, SERVFAIL), CNAME chain, TTLs, the server that answered
and query time. It fails with exit code 127 if dig is not installed - then use use_dig=False.

The next two parameters require use_dig=True:
record_type is one of A (default), AAAA, CNAME, MX, NS, TXT, SOA, PTR, SRV, CAA.

server (IP address or hostname, e.g. '8.8.8.8') asks that DNS server instead of the ones in
/etc/resolv.conf - compare both answers to tell a broken resolver from a broken record.
