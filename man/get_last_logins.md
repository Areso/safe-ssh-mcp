# get_last_logins

`get_last_logins(lines=50, since=None)`

Lists recent SUCCESSFUL logins (last, from wtmp) to a remote Linux host via SSH, newest first:
user, terminal, source address, login/logout time. Also shows reboots.

For failed login attempts use get_failed_logins.

On BusyBox hosts (Alpine), where last takes no options, the output is plain `last`
cut to `lines` rows: its first line starts with '# BusyBox', times have no year,
and since is not supported (the tool fails with a message saying so).

Optional since limits them to a time window: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS'.
