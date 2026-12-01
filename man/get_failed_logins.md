# get_failed_logins

`get_failed_logins(lines=50, since=None)`

Lists recent FAILED login attempts (lastb, from btmp) on a remote Linux host via SSH, newest first:
attempted user, terminal, source address, time. USE THIS TOOL to check for brute-force attempts.

Requires root, since btmp is not world-readable: when the login user is not root,
the command is run through passwordless sudo or doas (sudo -n / doas -n).

Optional since limits them to a time window: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS'.
