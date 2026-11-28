# check_http: one GET from the host, status and timings only, never the body

Date: 2026-11-28
Status: accepted

## Decision

`check_http(target_host, scheme="https", target_port=None, path="/")` sends one GET request
from the remote host and returns what it says about the endpoint, not what the endpoint
returns:

- **curl**: `curl -q -sS --fail -o /dev/null --proto =http,https --connect-timeout 10
  --max-time 20 -w ...` prints `http_code`, `http_version`, `remote_ip`, `remote_port`,
  `redirect_url`, `ssl_verify_result` and the `time_*` fields (DNS, TCP, TLS, first byte,
  total). `ok` is True for a status below 400 (`--fail`: exit 22 otherwise, with every field
  still printed).
- **No curl** (Alpine, minimal images): `wget -S --spider`, filtered to the status lines,
  `Location` and wget's own messages; no timings. GNU wget gets `--no-config` and
  `--max-redirect=0`; BusyBox wget has neither, follows redirects and reads no rc file.
- **Neither**: exit 127.

The URL is built by the server from parts; the caller never passes a URL:

- `scheme`: `http` or `https`, exactly.
- `target_host`: `is_valid_hostname` / `is_valid_ip_address`, as `check_tcp_connect`. An
  IPv6 address goes in brackets.
- `target_port`: `is_valid_tcp_port`, or None for the scheme's default.
- `path`: `/` then ASCII letters, digits and `. _ ~ / -`, at most 512 characters, no `..`
  segment (`is_valid_http_path`). So no query string, fragment, `%`-encoding, userinfo or
  spaces.

What is never shown, or never done:

- **The body.** curl writes it to `/dev/null`; `--spider` does not fetch it.
- **Response headers**, except the status line and `Location`: `Set-Cookie`, auth and
  token headers stay out, so the tool needs no redaction.
- **Query strings and fragments of redirect targets**: `redirect_url` and `Location` are cut
  at the first `?` or `#` (OAuth `state`, signed URLs).
- **Redirects** (curl, GNU wget): the 3xx and its target are the answer; the model calls
  again for the target.
- **Proxy values**: a `# proxy variables set:` line names the `*_proxy` variables of the SSH
  session, without their values (a proxy URL can hold a password).
- **TLS skipping**: no `-k`. A failed verification is a finding (curl exit 60,
  `ssl_verify_result`).

## Why

- **The body is what makes HTTP different from `check_tcp_connect`.** With the body, the
  tool would read any page the host can reach: admin consoles, internal APIs, cloud metadata
  (`http://169.254.169.254/` returns instance credentials). That is the arbitrary read that
  [no_arbitrary_file_read.md](no_arbitrary_file_read.md) rules out for files, done over the
  network. Status and timings answer the diagnostic question (is it up, how slow, where does
  the time go, does TLS verify) without it.
- **Parts instead of a URL.** A URL validator has to get userinfo, backslashes, encodings and
  every scheme curl knows (`file://`, `dict://`, `gopher://`, `ldap://`, ...) right. Parts with
  closed patterns leave nothing to get wrong. `--proto =http,https` is a second line of
  defence.
- **No query string.** A GET is not always side-effect free: badly designed apps act on
  `?action=delete`, `?token=...`. Health endpoints rarely need a query; it can be added later
  as a closed list if one does.
- **`-q` first.** Without it curl reads `~/.curlrc` on the host, which can add `-o FILE` (a
  write on the host), `-L`, `-k` or a proxy. `--no-config` does the same for GNU wget.
- **No redirects.** Following one sends a second request to a place the caller did not
  choose, possibly another host or the metadata address; returning the 3xx keeps every
  request one the caller asked for. BusyBox wget cannot be stopped, so it is a documented
  gap of the fallback.
- **`--fail`.** "Up" for a health check means 2xx/3xx; a 503 is the finding, so it is
  `ok=False`.
- **10 s to connect, DNS included.** glibc's resolver waits 5 s before it retries a lost
  query, so with 5 s one lost DNS packet failed the check ("Resolving timed out after 5001
  milliseconds", seen once on the Fedora 44 VM, whose resolver answered in under 10 ms
  right after). 10 s covers one retry; 20 s in all.
- **GNU wget and 3xx.** With `--max-redirect=0` GNU wget exits 8 on a redirect, so the
  fallback gives `ok=False` for a 3xx where curl gives True. Rare (hosts with GNU wget
  usually have curl), and the status line is in the output.

## Accepted risks

- **The target sees a GET.** The remote host stays as it was, but the target is any
  address, `localhost` included, and an app that acts on a GET acts on this one. The
  docstring points the model at health and status endpoints; `SECURITY.md` makes the
  operator responsible for what a GET does on their apps.
- **HTTP-level probing.** On top of `check_tcp_connect`, the tool tells which paths exist
  (200 / 404) and what is behind a port. That is the "remote host's network" risk in
  `SECURITY.md`, one request per call.

## Checked

2026-11-28, on Debian 13 (curl 8.14, and GNU wget 1.25 with curl hidden), Ubuntu 24.04,
Fedora 44, CentOS Stream 10, AlmaLinux 9, Rocky Linux 9, Oracle Linux 9.8 (curl 7.76) and
Alpine 3.24 (BusyBox wget 1.37): 200, 404, an http to https 301, a refused port, an expired
certificate (`expired.badssl.com`) and a name that does not resolve. Same result on every
curl host (exit 0 / 22 / 0 / 7 / 60 / 6); on Alpine exit 1 for every failure, with wget's
message saying which.
