# get_top

`get_top()`

Collects top's snapshot from a remote Linux host via SSH (top -b -n 2 -d 1 -c -w 512).

Takes two samples 1 second apart and returns the second one, so CPU usage is the current one
(the first sample of top shows averages since boot). The output is cut to the first 30 lines:
the summary and the top CPU consumers.

On BusyBox hosts (Alpine), where top has no -c / -w, the output is plain `top -b -n 1`,
cut to 30 lines too: its first line starts with '# BusyBox' and the columns differ.

Process command lines can hold secrets (--password=..., URLs with credentials).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
