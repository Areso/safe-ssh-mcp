# get_ps_aux_top_mem_consumers

`get_ps_aux_top_mem_consumers()`

Lists top 10 mem consumers, MEM desc (ps aux --sort=-%mem).

On BusyBox hosts (Alpine), where ps cannot sort and has no %MEM, the output is
`ps -o pid,user,rss,vsz,args` sorted by RSS instead: its first line starts with
'# BusyBox' and sizes are in KB unless they carry an m or g suffix.

Process command lines can hold secrets (--password=..., URLs with credentials).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
