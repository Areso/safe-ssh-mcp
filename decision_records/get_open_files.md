# get_open_files: open files of processes, from /proc/<pid>/fd

Date: 2026-11-30
Status: accepted

`get_open_files(pid=None, name=None, path=None, deleted_only=False, lines=200)` lists the
files that processes have open, like `lsof`. Its main use is `deleted_only=True`: a disk is
full but `du` cannot find what fills it, or the space did not come back after a log was
deleted, because a deleted file stays on disk while a process holds it open. The output
explains itself (a header row and `#` summary lines); this record is about why the tool is
built the way it is.

## 1. One tool with filters, not two

`pid`, `name`, `path` and `deleted_only` are filters of one tool, not a separate
`get_deleted_open_files` next to a `get_open_files`.

Why: both would read the same place (`/proc/<pid>/fd`) the same way, and differ only in
which rows they keep. The server already has 71 built-in tools, and every tool costs the
model context and one more choice.

## 2. deleted_only defaults to False

Even though the deleted case is the main use, `deleted_only` is off by default, and the
description leads with `deleted_only=True` instead.

Why: with `True` as the default, `get_open_files(pid=1234)` would show only the deleted
files of that process, which nobody calling it expects. Each parameter is a plain filter,
so a call means what it says. Rejected: `deleted_only=True` by default (considered first,
before `pid` and `name` were added).

## 3. /proc is read directly, not through lsof

The tool runs one `ls -l` over `/proc/[0-9]*/fd/` and one awk, then `stat -L` for sizes.

Why: `lsof` is not always installed (minimal and container images), and where it is the
BusyBox one (Alpine), it has no options: it ignores `+L1` and lists every descriptor.
`ls -l`, awk and `stat -L -c` behave the same in GNU coreutils and BusyBox, so one command
works on both. `find -lname` was rejected too: GNU only.

## 4. Read-only: nothing is truncated or closed

The tool shows which process holds the space. It never frees it: no `: > /proc/<pid>/fd/N`
(the usual trick to empty a deleted log), no signal, no restart. It reads names and sizes
(`ls -l`, `stat -L`), never contents.

Why: the server's promise is that the host stays as it was ([SECURITY.md](../SECURITY.md)).
Emptying a file another process writes to destroys data, and which fix is right (reopen
the logs, restart the service, wait) depends on the service: that is the operator's call.

## 5. ON_DISK is the blocks on disk, not the size

`ON_DISK` is blocks x block size from `stat`; `SIZE` is the apparent size. With
`deleted_only`, rows are sorted by `ON_DISK` and the total adds `ON_DISK`.

Why: the question is how much disk the files hold. A sparse file (a VM image, a database
preallocation) can have a large apparent size while taking little space, and sorting by
`SIZE` would put the wrong file first.

## 6. A deleted file is counted once

The `# deleted files still open:` total counts each file once, by device and inode, however
many processes or descriptors hold it.

Why: processes share descriptors. nginx workers inherit the master's log descriptor, a
child inherits its parent's, so a 10 GB deleted log open in 8 processes would otherwise
count as 80 GB. Every holder is still listed as a row, since every one of them has to let
go before the space comes back.

## 7. Only files are listed; the rest is counted

Without `path`, sockets, pipes, anonymous inodes, `/dev`, `/proc`, `/sys` and `/memfd:`
are not listed, only counted in a `# also open, not listed:` line. `/memfd:` is never
listed, as it is memory, not disk. With `path`, everything under it is listed, `/dev`
included if the path is there.

Why: on a busy host most descriptors are sockets (on the 512 MB test VM with MySQL and
PostgreSQL: 208 of 540), and listing them would push the files out of the `lines` cap.
Sockets have their own tools (`get_tcp_connections`, `get_listening_sockets`). The counts
still answer "too many open files": they show which kind piles up.

## 8. File names are not redacted

Unlike `get_process_info`, which redacts the command line, the paths are shown as they are.

Why: a command line can carry a secret as an argument (`--password=...`). A path names a
file; it does not contain the file's contents. `get_process_executable_files` shows paths
unredacted for the same reason.

## 9. get_process_files was renamed

With this tool, `get_process_files` became `get_process_executable_files`.

Why: it lists the files a process runs as code (its executable and shared libraries, from
`/proc/<pid>/maps`), not the files it has open. Next to `get_open_files`, the old name
suggested the latter, and it had already misled us: a deleted log was expected to show
up in it.

## Checked live (2026-11-30)

Ubuntu 24.04 (GNU) and Alpine 3.24 (BusyBox), each with a 3 MB log deleted while two
processes (parent and child) held it: `deleted_only` listed it twice and totalled it once.
On Ubuntu the deleted files matched `lsof -nP +L1` exactly (6 descriptors, 5 files: the log
and 4 empty `/tmp/#<number>` files that MySQL keeps open by design; MariaDB on Alpine
keeps the same in `/var/tmp`). `pid`, `name`, `path`, `lines` and the three "not found"
answers gave the same results on both.

## Limits

- A process can exit between the listing and `stat`: its row then shows `-` for the sizes.
- Paths are as the process sees them: for a process in a container, in its own mount
  namespace. The total names the filesystem from the host's `/proc/self/mountinfo`, or
  `device M:N` when the host does not mount that device.
- Files in `/dev/shm` are memory (tmpfs), not disk: without `path` they are counted under
  `/dev`, not listed.

Input checks: [input_validation.md](input_validation.md). Running as root, and the
fallback: [as_root.md](as_root.md).
