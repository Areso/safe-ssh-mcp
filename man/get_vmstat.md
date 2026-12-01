# get_vmstat

`get_vmstat()`

Samples system activity for 4 seconds with vmstat (5 reports, 1 second apart): run queue and
blocked processes (r, b), memory, swap-in/out (si, so), block I/O (bi, bo), interrupts and
context switches (in, cs) and the CPU split (us, sy, id, wa, st).

USE THIS TOOL to see what the host is doing right now: swapping, I/O wait, CPU saturation.

The FIRST report line is the average since boot - judge the current state by the other four.
