# get_cpu_info

`get_cpu_info(include_flags=False)`

Describes the CPUs of a remote Linux host via SSH (lscpu): architecture, model name,
number of CPUs, sockets, cores and threads per core, caches, NUMA nodes, hypervisor
and CPU vulnerability mitigations. The last line gives the current frequency
('CPU MHz now (/proc/cpuinfo): min, average, max over N CPUs'); it is missing on
hosts that do not report it (most ARM).

The CPU flags (avx2, aes, ...) are left out unless include_flags=True: the line is long.

Where lscpu is not installed (e.g. Alpine), the output starts with a
'# lscpu is not installed' line and lists the distinct model lines of /proc/cpuinfo
(model name, cache size, cpu cores, ...) instead, with the field names of /proc/cpuinfo.
