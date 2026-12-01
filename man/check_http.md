# check_http

`check_http(target_host, scheme='https', target_port=None, path='/')`

Checks FROM a remote Linux host (reached via SSH) whether an HTTP(S) endpoint answers,
with one GET request (curl): the status code, where the time goes and whether TLS
verified. USE THIS TOOL for health and status endpoints ('/healthz', '/status') of a
service as seen from that host; it is not for reading pages: the response body is
never shown. Do not confuse target_host/target_port with host/port, which are the SSH
connection to the machine the check runs on.

The URL is built from scheme ('http' or 'https'), target_host (a hostname or an
IPv4/IPv6 address), target_port (1-65535; default 80 / 443) and path ('/' followed by
ASCII letters, digits and '. _ ~ / -'; no query string).

Output (curl): http_code, http_version, remote_ip, remote_port, redirect_url (without
its query string), ssl_verify_result (0 = verified), and the times in seconds from the
start: time_namelookup (DNS), time_connect (TCP), time_appconnect (TLS),
time_starttransfer (first byte) and time_total.

ok=True means a response with a status below 400. A 4xx/5xx gives ok=False, exit code
22, and still all the fields. Redirects are not followed: the 3xx and its redirect_url
are the answer; call again for the target. A connection, DNS or TLS failure is in
stderr, with http_code 000. A '# proxy variables set:' line names the proxy variables
of the SSH session, which may route the request.

Where curl is missing (e.g. Alpine), wget --spider is used: status lines, Location and
wget's messages, no timings. BusyBox wget follows redirects; GNU wget does not, and a
3xx then gives ok=False ('0 redirections exceeded').

Fails with exit code 127 if neither curl nor wget is installed on the host.
