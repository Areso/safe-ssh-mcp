# get_hostname

`get_hostname()`

Collects the hostname of a remote Linux host via SSH, as the host itself reports it.

Output: "hostname: \<name>" (the kernel hostname, uname -n), then "fqdn: \<name>"
(hostname -f) when the host can resolve its fully qualified name; that line is
absent otherwise.
