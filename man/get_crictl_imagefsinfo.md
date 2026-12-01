# get_crictl_imagefsinfo

`get_crictl_imagefsinfo()`

Collects crictl imagefsinfo output (mountpoint, used bytes and inodes of the CRI image
filesystem of a kubernetes node) from a remote Linux host via SSH.

USE THIS TOOL to investigate image garbage collection and DiskPressure. Usually requires root.
