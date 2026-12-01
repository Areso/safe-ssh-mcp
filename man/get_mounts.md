# get_mounts

`get_mounts()`

Lists mounted filesystems with their mount point, source device, filesystem type and
mount options (findmnt, as a tree; /proc/mounts if findmnt is not installed).

USE THIS TOOL to find a filesystem that was remounted read-only after an error ('ro' in
the options), to check options like noexec/nosuid, and to see network (nfs, cifs),
overlay and tmpfs mounts. For free space use get_disk_free instead.
