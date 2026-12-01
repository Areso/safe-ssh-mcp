# get_open_files

`get_open_files(pid=None, name=None, path=None, deleted_only=False, lines=200)`

Lists the files that processes have open on a remote Linux host via SSH, like lsof (from
/proc/\<pid>/fd). USE deleted_only=True when a disk is full but du cannot find what fills
it, or the space did not come back after a file (a log) was deleted: a deleted file stays
on disk while a process holds it open, until that process closes it (reopen its logs,
e.g. logrotate's postrotate signal, or restart it).

Filters, all optional and combined: pid and/or name (the process name as ps shows it,
as in get_process_info); path, an absolute path: the open files at it or under it (a log:
which process writes it; a mount point that umount says is busy: who holds it);
deleted_only. Without filters: every open file of every process.

Output: tab-separated rows PID COMMAND FD MODE (r, w or rw) SIZE ON_DISK (both in bytes)
PATH, plus a last column "deleted" for a file deleted while open. Rows are sorted by PID
and FD; with deleted_only by ON_DISK, largest first. At most `lines` rows (1-1000,
default 200); a '# showing the first N of M' line says when more matched.

With deleted_only, a '# deleted files still open: N ..., X on disk: \<mount> \<size>; ...'
line totals them per filesystem, each file once even if several processes hold it.

Some programs keep deleted temporary files open by design (MySQL / MariaDB: a few
'/tmp/#\<number>', usually of 0 bytes); what matters is ON_DISK.

Without path, only files are listed; a '# also open, not listed:' line counts the rest
(sockets, pipes, anon_inodes, /dev, other: /proc, /sys, memory files; with deleted_only
also the files not deleted). For sockets use get_tcp_connections or get_listening_sockets.

Only names and sizes are read, never contents, and nothing is changed: no file is
truncated or closed.

If the login user is not root, runs through sudo -n / doas -n to see every process; if
that is not allowed, runs as the login user after a '# not run as root' line (only that
user's processes are then listed). A pid or name that matches no process gives ok=False.
