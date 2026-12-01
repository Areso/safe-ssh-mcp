# get_libc_version

`get_libc_version()`

Collects C library implementation and version (glibc or musl) from a remote Linux host via SSH.

Uses ldd --version; musl is detected by the presence of /lib/ld-musl-\* loader.

The last line, "package: \<name> \<version>", is the distro package version
(e.g. 2.39-0ubuntu8.9, 2.34-289.el9, 1.2.6-r3) that security data is keyed by;
it is taken from dpkg, rpm or apk and is absent on other distros.
