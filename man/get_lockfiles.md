# get_lockfiles

`get_lockfiles(abs_paths, include_contents=False, max_depth=4)`

Finds dependency lockfiles under the given absolute app paths on a remote Linux host via SSH:
composer.lock (PHP), package-lock.json, yarn.lock, pnpm-lock.yaml (Node.js),
requirements\*.txt, poetry.lock, uv.lock, Pipfile.lock (Python), Gemfile.lock (Ruby),
go.sum (Go) and Cargo.lock (Rust).

Skips node_modules, vendor, .git, venv and .venv directories.

Lists the files found with size and mtime (ls -l). With include_contents=True prints the files
instead (the first 20 found), each after a '===== \<path> (\<size> bytes) =====' line.

A file is always printed WHOLE or not at all, never cut: a file over 5 MB, or one that would
take the output over 10 MB in total, gets a '===== \<path> (skipped: ...) =====' line instead.

The output can be several MB - call without include_contents first to see the sizes,
then narrow abs_paths to the application you need.

With include_contents=True, credentials in URLs (--index-url https://user:\<redacted>@host,
git+https://\<redacted>@host, ?private_token=\<redacted>, &sig=\<redacted>) and known token prefixes are replaced by '\<redacted>', and
redaction.replaced says how many; the sizes in the '=====' lines are those of the files
on disk. Only these forms are caught, so that package names and versions stay intact:
a secret written another way is still shown. ${VAR} placeholders stay visible.
