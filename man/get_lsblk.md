# get_lsblk

`get_lsblk()`

Lists the block devices of a remote Linux host via SSH (lsblk): disks, their partitions,
loop and device-mapper (LVM, LUKS) devices, with MAJ:MIN, removable (RM), size,
read-only (RO), type and mount points ([SWAP] for swap).

Where lsblk is not installed (e.g. Alpine), the output starts with a
'# lsblk (util-linux) is not installed' line and lists the same columns read from
/sys/block, /proc/mounts and /proc/swaps; device-mapper devices are listed by their
dm name and not nested under the disks they are built on.
