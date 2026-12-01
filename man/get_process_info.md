# get_process_info

`get_process_info(pid=None, name=None)`

Details of ONE process on a remote Linux host via SSH, given by pid or by name. Use
get_ps_aux_top_cpu_consumers, get_ps_aux_top_mem_consumers or get_top first to find it.

Give pid, or name, or both: with both, the process is described only if that PID still
has that name (a PID from an earlier call may have been given to another process after
a restart). name is matched exactly against the process name (COMM in ps, at most 15
characters, e.g. nginx, php-fpm8.2); when several processes have it, the 5 with the
lowest PIDs are described.

Per process, in sections starting with '#':
- ps: PID, PPID, user, state (D = waiting on I/O, Z = zombie), nice, elapsed seconds and
start time, %CPU, %MEM, RSS, VSZ, threads, wait channel, command line. On BusyBox
(Alpine) fewer columns.
- /proc/\<pid>/status: state, parent, uids, threads, memory now and at its peak (VmHWM),
swap used (VmSwap), context switches (many non-voluntary ones: CPU contention),
capabilities, NoNewPrivs, seccomp.
- /proc/\<pid>/cgroup: the systemd unit or container the process belongs to.
- open file descriptors (the count) and /proc/\<pid>/limits: compare with Max open files.
- /proc/\<pid>/oom_score and oom_score_adj: who the OOM killer picks first.
- /proc/\<pid>/io: bytes read and written (root, or the process owner).

The environment of the process is not shown. If the login user is not root, the tool
runs through sudo -n / doas -n; if that is not allowed, it runs as the login user after
a '# not run as root' line, and open files and I/O of other users' processes are then
not readable.

Process command lines can hold secrets (--password=..., URLs with credentials).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
