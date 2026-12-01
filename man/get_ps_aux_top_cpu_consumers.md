# get_ps_aux_top_cpu_consumers

`get_ps_aux_top_cpu_consumers()`

Lists top 10 cpu consumers, CPU desc (ps aux --sort=-%cpu).

On BusyBox hosts (Alpine), where ps cannot sort, the output comes from `top -b -n 1`
instead: its first line starts with '# BusyBox', the columns differ, and %CPU is the
usage at this moment, not the average over the process lifetime that ps reports.

Process command lines can hold secrets (--password=..., URLs with credentials).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
