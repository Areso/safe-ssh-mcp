# get_fstab

`get_fstab()`

Returns /etc/fstab of a remote Linux host via SSH as written, comments included: the
filesystems and swap configured to be mounted at boot, with their sources (UUID=, LABEL=
or a device), mount points, types and options (noauto, nofail, ro, ...).

What is mounted now is get_mounts; to find fstab entries that are not mounted, mounted
read-only by mistake or would fail on the next boot, use get_mount_problems.

Mount options can hold secrets (cifs password=, user=name%password).

Values that look like secrets are replaced by `<redacted>`: see [Redaction](README.md#redaction).
