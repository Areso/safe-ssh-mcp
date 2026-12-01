# get_pressure

`get_pressure()`

Returns Linux pressure stall information (PSI) for CPU, I/O and memory in one call.

USE THIS TOOL to tell which resource the host is short of: unlike load average, it shows
how much time tasks actually spent waiting for each resource.

'some' = share of time at least one task was stalled, 'full' = all non-idle tasks were stalled
at once; avg10/avg60/avg300 are percentages over the last 10, 60 and 300 seconds,
total is the cumulative stall time in microseconds.

Prints 'PSI not supported' for a resource if the kernel is older than 4.20 or PSI is disabled.
