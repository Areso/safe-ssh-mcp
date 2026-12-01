# get_host_overview

`get_host_overview()`

Collects a broad first look at a remote Linux host in one tool call: a good first call
on an unfamiliar host, before the narrower tools. Facts only: no thresholds, no
findings, no judgement of what is normal; interpreting them is left to the caller.

Each section is exactly the result of the tool named in its source_tool, with that
tool's defaults (its timeout included), so that tool's description applies to it:
hostname (get_hostname), os_release (get_distroname_version), kernel (get_kernel_version),
libc (get_libc_version), uptime (get_uptime), cpu (get_cpu_info), memory (get_free_memory),
pressure (get_pressure), disk_free (get_disk_free), inode_usage (get_inode_usage),
mount_problems (get_mount_problems), failed_units (get_systemd_list_failed),
top_cpu_processes (get_ps_aux_top_cpu_consumers), top_memory_processes
(get_ps_aux_top_mem_consumers), listening_sockets (get_listening_sockets),
socket_summary (get_socket_summary, top 20 rows), journal_errors (get_journal_errors,
last 200 warnings and errors).

Parts that need root (findmnt --verify in mount_problems, process names in
listening_sockets and socket_summary) use sudo -n / doas -n and fall back as those tools do.

data.sections maps each section, in this order, to {source_tool, ok, exit_code, stdout,
stderr, seconds} plus timed_out and error when that tool's result has them. seconds is
the time of the section's SSH call as seen from this server.

mount_problems, top_cpu_processes, top_memory_processes and journal_errors are redacted
as their tools are: values that look like secrets (passwords, tokens, keys, credentials
in URLs) are replaced by '\<redacted>' and redaction_replaced says how many; the
pattern-based caveats are in data.redaction_note.

A section that does not apply to the host fails on its own (e.g. failed_units and
journal_errors without systemd: exit code 127) and the others still run; ok is True
when the host was reachable for every section, whatever the sections returned.

timeout (seconds, 1-360), when given, is the limit for EACH section instead of its
tool's default (60 s). The sections run one after another over one SSH
connection: usually a few seconds in all.

The output is not shortened: about 10-20 KB on a typical server.
