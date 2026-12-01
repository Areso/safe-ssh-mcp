# get_mpstat

`get_mpstat(samples=3, interval=1)`

Measures CPU usage PER CORE with mpstat -P ALL: `samples` samples, each covering
`interval` seconds. Prints the all-CPU row of each sample, then an Average block with one
row per CPU: %usr, %nice, %sys, %iowait, %irq, %soft, %steal, %guest, %gnice, %idle.

USE THIS TOOL when total CPU looks fine but the host is slow: a single core at 100%
(a single-threaded bottleneck, or interrupts all landing on one core) hides in the
totals of top and vmstat. High %steal means the hypervisor gives the VM's CPU time to
other VMs - it cannot be fixed from inside the VM.

The call takes samples x interval seconds; timeout must be at least that plus 5.

Where sysstat is not installed (e.g. Alpine), the output starts with a
'# sysstat is not installed' line and the same columns are computed from /proc/stat
(samples are numbered instead of timed).
