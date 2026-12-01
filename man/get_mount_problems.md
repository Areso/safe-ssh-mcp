# get_mount_problems

`get_mount_problems()`

Finds filesystem mount problems on a remote Linux host via SSH, by checking /etc/fstab
against what is mounted now. USE THIS TOOL when a filesystem or disk is missing, the host
did not come back after a reboot, or writes fail with "Read-only file system".

Part 1 prints one line per problem, then a summary ('no problems found (N fstab entries
checked)' when all is well):

- `NOT MOUNTED`: configured in fstab but not mounted now.
- `READ-ONLY`: configured read-write but mounted read-only. The kernel usually remounts a
  filesystem read-only after I/O errors.
- `SWAP NOT ACTIVE` / `SWAP NOT FOUND`: a configured swap is off, or its device is gone.

noauto entries are skipped. "(nofail ...)" means the boot did not wait for it.

Part 2 is findmnt --verify: would each entry still mount on the NEXT boot (the source
device exists, the mount point exists, the type matches the disk)? An entry can be
mounted now and still fail then, e.g. after fstab was edited or a disk was replaced.
Where findmnt is missing or too old (e.g. Alpine) part 2 says so.

It runs through sudo -n / doas -n when the login user is not root (only root can read
the on-disk filesystem type); if that is not allowed, it runs as the login user after a
"# not run as root" line.

To see the whole fstab use get_fstab; for everything mounted now use get_mounts.

Mount options in the output can hold secrets (cifs password=, user=name%password).
Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
