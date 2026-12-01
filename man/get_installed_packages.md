# get_installed_packages

`get_installed_packages()`

Lists installed packages with versions on a remote Linux host via SSH, using the first
available package manager. The FIRST output line starts with '#' and names the package
manager and the columns; the rest is one package per line, tab-separated:

- dpkg (Debian/Ubuntu): package, version, architecture, status ('ii' installed, 'hi'
  installed and held), source_package, source_version. Security advisories for
  Debian/Ubuntu are keyed by SOURCE package (openssh, not openssh-server). Removed
  packages whose config files are left behind (state 'rc') are not listed.
- rpm (RHEL/Fedora/SUSE): package, epoch (0 if the package has none), version, release,
  architecture, source_rpm (file name of the source RPM, e.g. openssh-8.7p1-38.el9.src.rpm
  for openssh-server). Compare versions as epoch:version-release. Imported GPG keys
  (gpg-pubkey) are not listed.
- apk (Alpine): package, version, architecture, origin. Security advisories for Alpine are
  keyed by ORIGIN (openssl, not libcrypto3); it has the same version as the package.
