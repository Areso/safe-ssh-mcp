# get_journalctl_disk_usage

`get_journalctl_disk_usage()`

Shows how much disk space the systemd journal takes (journalctl --disk-usage): the sum
of all active and archived journal files. USE THIS TOOL when /var/log is large or the
disk is full on a systemd host.

If the login user is not root, runs through sudo -n / doas -n so that every journal is
counted; if that is not allowed, runs as the login user and says so in a
"# not run as root" line (the total then covers only the journals it can read).
