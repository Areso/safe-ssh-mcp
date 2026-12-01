# get_process_executable_files

`get_process_executable_files()`

Shows which packages' code every running process executes on a remote Linux host via
SSH: its executable, the shared libraries it has loaded, and the package that owns each
of those files. USE THIS TOOL to find which services really use a library (e.g. is the
vulnerable libssl loaded by anything that listens on the network?) and which processes
still run a binary or library that was replaced or deleted since they loaded it (e.g. by
an upgrade) and need a restart: their lines end in "deleted".

Only files mapped as executable code are listed (the program and its shared libraries,
from `/proc/<pid>/maps`), not the files a process has open, such as logs, data files or
sockets (`/proc/<pid>/fd`): a deleted log that still takes disk space is not shown here
(use get_open_files). Combine the pids with get_listening_sockets.

The output has two parts, tab-separated:

1. Per process a line `P <pid> <name> <executable>`, followed by one line `F <file>` for
   every file it has mapped as executable code. A last column "deleted" (on a P line: the
   executable; on an F line: that file) means the file was replaced or deleted after the
   process loaded it: the process still runs the old code. '/memfd:...' files are
   anonymous memory (e.g. JIT code), not files on disk, and are always "deleted".
2. After a line starting with "# owners": the package of each of those files. rpm and
   apk: `<package> <file>`. dpkg: `<package>[:arch][, <package>...]: <file>`, as printed by
   dpkg-query -S. A file missing here belongs to no package. With a merged /usr a file
   may be listed as /lib/... or /bin/... where part 1 says /usr/lib/... or /usr/bin/...,
   or the other way round.

If the login user is not root, part 1 runs through sudo -n / doas -n to see all
processes; if that is not allowed, it runs as the login user and says so in a
"# not run as root" first line (only that user's own processes are then listed).
