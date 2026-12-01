# get_iostat

`get_iostat(samples=3, interval=1)`

Measures disk I/O and CPU usage with iostat -x -m: `samples` reports, each covering
`interval` seconds (the since-boot report is skipped, so every number is current).

Per device: reads and writes per second (r/s, w/s), MB/s, average wait per request in ms
(r_await, w_await), queue length (aqu-sz) and %util (time the device was busy).

USE THIS TOOL when the host is slow and vmstat or get_pressure shows I/O wait, to find
which disk is saturated (%util near 100, high await). loop and ram devices are left out.

The call takes samples x interval seconds; timeout must be at least that plus 5.

Where sysstat is not installed (e.g. Alpine), the output starts with a
'# sysstat is not installed' line and the same main columns are computed from
/proc/stat and /proc/diskstats (whole disks only, no partitions).
