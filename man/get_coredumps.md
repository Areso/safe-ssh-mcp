# get_coredumps

`get_coredumps(command='list', pid=None, lines=50, since=None)`

Inspects crashes (core dumps) recorded by systemd-coredump on a remote Linux host via SSH.

command='list' lists the last `lines` core dumps (time, PID, signal, executable), below the column header.

When there are no core dumps, coredumpctl exits with code 1 and ok is False - that is not a failure.

command='info' shows details of a core dump (signal, command line, stack trace if available):
of the given pid, or of the most recent one when pid is omitted.

Optional since limits them to a time window: '30 min ago', '2 hours ago', 'today',
'yesterday' or 'YYYY-MM-DD HH:MM:SS'.

Seeing other users' core dumps usually requires root.
