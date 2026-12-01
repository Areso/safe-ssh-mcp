"""Tests that every MCP tool handler passes the correct command to run_ssh_command."""
import os
import shutil
import shlex
import subprocess

import pytest

import mcp_ssh


# ============================================================
# 18 simple tools — each is a thin wrapper around run_ssh_command
# ============================================================

@pytest.mark.parametrize("tool_func, expected_cmd", [
    (mcp_ssh.get_disk_free, "df -h"),
    (mcp_ssh.get_inode_usage, "df -i"),
    (mcp_ssh.get_dmesg, mcp_ssh.AS_ROOT_PREFIX + "$AS_ROOT dmesg"),
    (mcp_ssh.get_uptime, "uptime"),
    (mcp_ssh.get_current_datetime, "date"),
    (mcp_ssh.get_distroname_version, "cat /etc/os-release"),
    (mcp_ssh.get_kernel_version, "uname -srvm"),
    (mcp_ssh.get_hostname, mcp_ssh.HOSTNAME_CMD),
    (mcp_ssh.get_systemd_list_all, "systemctl list-units --all --no-pager"),
    (mcp_ssh.get_systemd_list_failed, "systemctl list-units --state=failed --no-pager"),
    (mcp_ssh.get_systemd_list_timers, "systemctl list-timers --no-pager"),
    (
        mcp_ssh.get_ps_aux_top_cpu_consumers,
        """set -o pipefail; if out=$(ps aux --sort=-%cpu 2>/dev/null); then printf '%s\\n' "$out" | awk 'NR <= 10'; """
        "else echo '# BusyBox: top -b -n 1, sorted by CPU usage at this moment'; "
        "top -b -n 1 | awk 'NR > 3 && NR <= 13'; fi",
    ),
    (
        mcp_ssh.get_ps_aux_top_mem_consumers,
        """set -o pipefail; if out=$(ps aux --sort=-%mem 2>/dev/null); then printf '%s\\n' "$out" | awk 'NR <= 10'; """
        "else echo '# BusyBox: ps -o pid,user,rss,vsz,args, sorted by RSS'; ps -o pid,user,rss,vsz,args | "
        """{ IFS= read -r header && printf '%s\\n' "$header"; """
        """awk '{v = $3 + 0; if ($3 ~ /m$/) v *= 1024; else if ($3 ~ /g$/) v *= 1048576; print v "\\t" $0}' """
        "| sort -n -r | awk 'NR <= 9' | cut -f 2-; }; fi",
    ),
    (mcp_ssh.get_free_memory, "free -h && echo && cat /proc/meminfo"),
    (
        mcp_ssh.get_pressure,
        'for r in cpu io memory; do echo "== $r =="; '
        "cat /proc/pressure/$r 2>/dev/null || echo 'PSI not supported'; done",
    ),
    (mcp_ssh.get_vmstat, "vmstat 1 5"),
    (mcp_ssh.get_mounts, "if command -v findmnt >/dev/null 2>&1; then findmnt; else cat /proc/mounts; fi"),
    (
        mcp_ssh.get_top,
        """out=$(top -b -n 2 -d 1 -c -w 512 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then printf '%s\\n' "$out" """
        """| awk '/^top -/{n++} n==2' | head -n 30; """
        "elif top --help 2>&1 | grep -q BusyBox; then out=$(top -b -n 1) || exit $?; "
        """echo '# BusyBox: top -b -n 1'; printf '%s\\n' "$out" | awk 'NR <= 29'; """
        """else printf '%s\\n' "$out" >&2; exit "$rc"; fi""",
    ),
    (mcp_ssh.get_docker_ps_all, mcp_ssh.DOCKER_PREFIX + "$DOCKER ps --all"),
    (mcp_ssh.get_docker_images, mcp_ssh.DOCKER_PREFIX + "$DOCKER images --digests"),
    (mcp_ssh.get_crontab_tasks, mcp_ssh.crontab_tasks_cmd()),
    (mcp_ssh.get_cron_jobs, mcp_ssh.cron_jobs_cmd()),
    (mcp_ssh.get_listening_sockets, mcp_ssh.LISTENING_SOCKETS_CMD),
    (mcp_ssh.get_process_executable_files, mcp_ssh.PROCESS_EXECUTABLE_FILES_CMD),
    (mcp_ssh.get_journalctl_disk_usage, mcp_ssh.JOURNAL_DISK_USAGE_CMD),
    (mcp_ssh.get_fstab, "cat /etc/fstab"),
    (mcp_ssh.get_mount_problems, mcp_ssh.mount_problems_cmd()),
])
def test_simple_tool_sends_correct_command(tool_func, expected_cmd, mock_run_ssh_command):
    tool_func(host="testhost", user="testuser")
    mock_run_ssh_command.assert_called_once()
    actual_cmd = mock_run_ssh_command.call_args[0][2]
    assert actual_cmd == expected_cmd


# ============================================================
# Simple tools — verify SSH args are forwarded correctly
# ============================================================

def test_tool_forwards_all_ssh_args(mock_run_ssh_command):
    mcp_ssh.get_uptime(
        host="myhost",
        user="myuser",
        port=2222,
        password_env="SECRET_PW",
        key_path="/tmp/key",
        timeout=30,
        accept_new_hostkey=True,
    )
    args, kwargs = mock_run_ssh_command.call_args
    assert args[0] == "myhost"
    assert args[1] == "myuser"
    assert args[3] == 2222
    assert args[4] == "SECRET_PW"
    assert args[5] == "/tmp/key"
    assert args[6] == 30
    assert args[7] is True


def test_tool_uses_default_args(mock_run_ssh_command):
    mcp_ssh.get_uptime(host="h", user="u")
    args, kwargs = mock_run_ssh_command.call_args
    assert args[3] == 22        # port
    assert args[4] is None      # password
    assert args[5] is None      # key_path
    assert args[7] is False     # accept_new_hostkey


# ============================================================
# get_disk_usage — command building (happy path)
# ============================================================

def test_disk_usage_command_building(mock_run_ssh_command):
    mcp_ssh.get_disk_usage(host="h", user="u", abs_path="/data")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith("find /data ")
    assert "-mindepth 1 -maxdepth 1" in cmd
    assert "-exec du -sh" in cmd
    assert "sort -rh" in cmd
    assert "head -n 20" in cmd


# ============================================================
# get_systemd_status — command building (happy path)
# ============================================================

def test_systemd_status_command_building(mock_run_ssh_command):
    mcp_ssh.get_systemd_status(daemon="nginx", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "systemctl status" in cmd
    assert "nginx" in cmd


# ============================================================
# get_service_logs_from_journalctl — command building (happy path)
# ============================================================

def test_journalctl_command_building(mock_run_ssh_command):
    mcp_ssh.get_service_logs_from_journalctl(service="sshd", host="h", user="u", lines=100)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "journalctl -xeu" in cmd
    assert "sshd" in cmd
    assert "-n 100" in cmd
    assert "--no-pager" in cmd


def test_journalctl_default_lines(mock_run_ssh_command):
    mcp_ssh.get_service_logs_from_journalctl(service="sshd", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "-n 200" in cmd


# ============================================================
# get_journal_errors — command building (happy path)
# ============================================================

def test_journal_errors_default_command(mock_run_ssh_command):
    mcp_ssh.get_journal_errors(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "journalctl -p warning -n 200 --no-pager"


def test_journal_errors_custom_lines(mock_run_ssh_command):
    mcp_ssh.get_journal_errors(host="h", user="u", lines=50)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "-n 50" in cmd


def test_journal_errors_current_boot_only(mock_run_ssh_command):
    mcp_ssh.get_journal_errors(host="h", user="u", current_boot_only=True)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "journalctl -p warning -n 200 --no-pager -b"


@pytest.mark.parametrize("lines", [0, -1, 1001, True, "200", 3.14])
def test_journal_errors_invalid_lines_rejected(lines, mock_run_ssh_command):
    result = mcp_ssh.get_journal_errors(host="h", user="u", lines=lines)
    assert result["ok"] is False
    mock_run_ssh_command.assert_not_called()


def test_journal_errors_non_bool_current_boot_rejected(mock_run_ssh_command):
    result = mcp_ssh.get_journal_errors(host="h", user="u", current_boot_only="yes")
    assert result["ok"] is False
    mock_run_ssh_command.assert_not_called()


# ============================================================
# get_cpu_info — lscpu, or a /proc/cpuinfo summary without it
# ============================================================

X86_CPUINFO = """processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Test CPU @ 2.0GHz
cpu MHz\t\t: 2000.000
cache size\t: 4096 KB
physical id\t: 0
cpu cores\t: 2
flags\t\t: fpu sse avx2
bugs\t\t: spectre_v1

processor\t: 1
vendor_id\t: GenuineIntel
model name\t: Test CPU @ 2.0GHz
cpu MHz\t\t: 3000.000
cache size\t: 4096 KB
physical id\t: 0
cpu cores\t: 2
flags\t\t: fpu sse avx2
bugs\t\t: spectre_v1
"""

ARM_CPUINFO = """processor\t: 0
BogoMIPS\t: 48.00
Features\t: fp asimd crc32
CPU implementer\t: 0x41
CPU part\t: 0xd0c
"""

LSCPU_FAKE = "printf 'Architecture: x86_64\\nModel name: Test CPU\\nFlags: fpu sse avx2\\n'"


def _run_cpu_info_cmd(tmp_path, cpuinfo, programs=None, include_flags=False):
    """Runs the command against a fake /proc/cpuinfo, with only the given fake programs
    (name -> script body) and the real awk, grep and uname on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("awk", "grep", "uname"):
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, body in (programs or {}).items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    cpuinfo_path = tmp_path / "cpuinfo"
    cpuinfo_path.write_text(cpuinfo)
    cmd = mcp_ssh.cpu_info_cmd(include_flags, str(cpuinfo_path))
    return subprocess.run(
        ["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)},
    )


def test_cpu_info_sends_command(mock_run_ssh_command):
    mcp_ssh.get_cpu_info(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.cpu_info_cmd(False)
    mcp_ssh.get_cpu_info(host="h", user="u", include_flags=True)
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.cpu_info_cmd(True)


@pytest.mark.parametrize("include_flags", ["yes", 1, None])
def test_cpu_info_non_bool_include_flags_rejected(include_flags, mock_run_ssh_command):
    result = mcp_ssh.get_cpu_info(host="h", user="u", include_flags=include_flags)
    assert result["ok"] is False
    mock_run_ssh_command.assert_not_called()


def test_cpu_info_lscpu_without_flags(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO, {"lscpu": LSCPU_FAKE})
    assert result.returncode == 0
    assert result.stdout == (
        "Architecture: x86_64\nModel name: Test CPU\n"
        "CPU MHz now (/proc/cpuinfo): min 2000, average 2500, max 3000 over 2 CPUs\n"
    )


def test_cpu_info_lscpu_with_flags(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO, {"lscpu": LSCPU_FAKE}, include_flags=True)
    assert result.returncode == 0
    assert "Flags: fpu sse avx2\n" in result.stdout


def test_cpu_info_lscpu_runs_in_c_locale(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO, {"lscpu": 'echo "LC_ALL=$LC_ALL"'})
    assert result.stdout.startswith("LC_ALL=C\n")


def test_cpu_info_lscpu_failure_is_not_hidden(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO, {"lscpu": "echo 'lscpu: boom' >&2; exit 3"})
    assert result.returncode == 3
    assert result.stdout == ""
    assert "lscpu: boom" in result.stderr


def test_cpu_info_without_lscpu_summarizes_cpuinfo(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO)
    assert result.returncode == 0
    lines = result.stdout.splitlines()
    assert lines[0] == mcp_ssh.CPU_INFO_NO_LSCPU_HEADER
    assert lines[1].startswith("Architecture: ")
    assert lines[2:] == [
        "CPU(s): 2",
        "vendor_id\t: GenuineIntel",
        "model name\t: Test CPU @ 2.0GHz",
        "cache size\t: 4096 KB",
        "physical id\t: 0",
        "cpu cores\t: 2",
        "CPU MHz now (/proc/cpuinfo): min 2000, average 2500, max 3000 over 2 CPUs",
    ]


def test_cpu_info_without_lscpu_with_flags(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, X86_CPUINFO, include_flags=True)
    assert result.returncode == 0
    assert result.stdout.count("flags\t\t: fpu sse avx2\n") == 1
    assert "bugs" not in result.stdout


def test_cpu_info_arm_without_lscpu(tmp_path):
    result = _run_cpu_info_cmd(tmp_path, ARM_CPUINFO, include_flags=True)
    assert result.returncode == 0
    assert result.stdout.splitlines()[2:] == [
        "CPU(s): 1",
        "Features\t: fp asimd crc32",
        "CPU implementer\t: 0x41",
        "CPU part\t: 0xd0c",
    ]
    assert "MHz" not in result.stdout


def test_cpu_info_unreadable_cpuinfo_fails(tmp_path):
    _run_cpu_info_cmd(tmp_path, X86_CPUINFO)  # only to set up the fake bin directory
    cmd = mcp_ssh.cpu_info_cmd(False, str(tmp_path / "missing"))
    result = subprocess.run(["/bin/bash", "-c", cmd], capture_output=True, text=True,
                            env={"PATH": str(tmp_path / "bin")})
    assert result.returncode != 0


# ============================================================
# get_socket_summary — ss -s, then ss -tanp / netstat -tanp counted on the host
# ============================================================

SS_TANP = """State      Recv-Q Send-Q  Local Address:Port    Peer Address:Port Process
LISTEN     0      4096          0.0.0.0:22          0.0.0.0:*     users:(("sshd",pid=1431,fd=3))
LISTEN     0      511           0.0.0.0:80          0.0.0.0:*     users:(("nginx",pid=100,fd=16))
LISTEN     0      4096             [::]:22             [::]:*     users:(("sshd",pid=1431,fd=4))
LISTEN     0      4096    127.0.0.53%lo:53          0.0.0.0:*     users:(("systemd-resolve",pid=599,fd=15))
ESTAB      0      0       10.0.0.5:22         203.0.113.9:50001   users:(("sshd",pid=2000,fd=4))
ESTAB      0      0       10.0.0.5:80         203.0.113.9:50002   users:(("nginx",pid=100,fd=22))
ESTAB      0      0       10.0.0.5:80         198.51.100.7:40000  users:(("nginx",pid=100,fd=23))
CLOSE-WAIT 1      0       10.0.0.5:80         198.51.100.7:40001  users:(("nginx",pid=100,fd=24))
ESTAB      0      0       10.0.0.5:58786    192.0.2.10:5432     users:(("app",pid=300,fd=11))
ESTAB      0      0       10.0.0.5:58787    192.0.2.10:5432     users:(("app",pid=300,fd=12))
SYN-SENT   0      1       10.0.0.5:58788    192.0.2.11:443      users:(("app",pid=300,fd=13))
TIME-WAIT  0      0       10.0.0.5:58789    192.0.2.10:5432
ESTAB      0      0      [::ffff:10.0.0.5]:22 [::ffff:203.0.113.9]:50003 users:(("sshd",pid=2001,fd=4))
ESTAB      0      0      [2001:db8::5]:58790 [2001:db8::1]:443   users:(("app",pid=300,fd=14))
"""

NETSTAT_TANP = """Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1431/sshd
tcp        0      0 10.0.0.5:22             203.0.113.9:50001       ESTABLISHED 2000/sshd
tcp        0      0 10.0.0.5:58786          192.0.2.10:5432         ESTABLISHED 300/app
tcp        0      0 10.0.0.5:58787          192.0.2.10:5432         CLOSE_WAIT  300/app
tcp        0      0 10.0.0.5:58789          192.0.2.10:5432         TIME_WAIT   -
tcp        0      0 10.0.0.5:58791          192.0.2.10:5432         FIN_WAIT2   -
tcp        0      0 :::22                   :::*                    LISTEN      1431/sshd
tcp        0      0 ::ffff:10.0.0.5:22      ::ffff:203.0.113.9:50003 ESTABLISHED 2001/sshd-session: alpine [priv]
"""

SS_S = "Total: 334\nTCP:   14 (estab 7, closed 1, orphaned 0, timewait 1)\n\n"


_FAKE_OUTPUTS = {}


def _fake_program(output):
    """A script body printing output, with shell builtins only (PATH holds no cat); the text
    is written to a file next to the fake programs by _run_socket_summary_cmd."""
    name = f"out{len(_FAKE_OUTPUTS)}.txt"
    _FAKE_OUTPUTS[name] = output
    return f'while IFS= read -r l; do printf "%s\\n" "$l"; done < "$(dirname "$0")/{name}"'


def _run_socket_summary_cmd(tmp_path, programs, top=20):
    return _run_socket_cmd(tmp_path, programs, mcp_ssh.socket_summary_cmd(top))


def _run_socket_cmd(tmp_path, programs, cmd):
    """Runs cmd with only the given fake programs (name -> script body), a fake id that
    prints 0 (root; override it for a login user without sudo/doas) and the real awk."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "awk").symlink_to(shutil.which("awk"))
    (bin_dir / "dirname").symlink_to(shutil.which("dirname"))
    for name, body in {"id": "echo 0", **programs}.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    for name, text in _FAKE_OUTPUTS.items():
        (bin_dir / name).write_text(text)
    return subprocess.run(["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)})


def _ss(tanp=SS_TANP):
    return f'if [ "$1" = -s ]; then {_fake_program(SS_S)}; else {_fake_program(tanp)}; fi'


def _section(stdout, title):
    """The lines of the section whose header starts with title, without its column header."""
    lines = stdout.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(title))
    out = []
    for line in lines[start + 2:]:
        if not line:
            break
        out.append(line.split())
    return lines[start], out


def test_socket_summary_sends_command(mock_run_ssh_command):
    mcp_ssh.get_socket_summary(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.socket_summary_cmd(20)
    mcp_ssh.get_socket_summary(host="h", user="u", top=5)
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.socket_summary_cmd(5)


@pytest.mark.parametrize("top", [0, 201, -1, True, "20", 2.5, None])
def test_socket_summary_invalid_top_rejected(top, mock_run_ssh_command):
    result = mcp_ssh.get_socket_summary(host="h", user="u", top=top)
    assert result["ok"] is False
    mock_run_ssh_command.assert_not_called()


def test_socket_summary_ss(tmp_path):
    result = _run_socket_summary_cmd(tmp_path, {"ss": _ss()})
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("== ss -s\n" + SS_S + "== TCP sockets by state\n")
    _, states = _section(result.stdout, "== TCP sockets by state")
    assert states == [["7", "ESTAB"], ["4", "LISTEN"], ["1", "CLOSE-WAIT"], ["1", "SYN-SENT"], ["1", "TIME-WAIT"]]
    header, conns = _section(result.stdout, "== TCP connections")
    assert header.endswith("top 20 of 7 groups (10 connections; 4 listening sockets: see get_listening_sockets)")
    assert conns == [
        ["2", "ESTAB", "in", ":22", "sshd"],
        ["2", "ESTAB", "in", ":80", "nginx"],
        ["2", "ESTAB", "out", "192.0.2.10:5432", "app"],
        ["1", "CLOSE-WAIT", "in", ":80", "nginx"],
        ["1", "ESTAB", "out", "[2001:db8::1]:443", "app"],
        ["1", "SYN-SENT", "out", "192.0.2.11:443", "app"],
        ["1", "TIME-WAIT", "out", "192.0.2.10:5432", "-"],
    ]
    header, peers = _section(result.stdout, "== peers of ESTAB")
    assert header == "== peers of ESTAB connections: top 20 of 4"
    assert peers == [["3", "203.0.113.9"], ["2", "192.0.2.10"], ["1", "198.51.100.7"], ["1", "2001:db8::1"]]


def test_socket_summary_top_limits_rows(tmp_path):
    result = _run_socket_summary_cmd(tmp_path, {"ss": _ss()}, top=2)
    header, conns = _section(result.stdout, "== TCP connections")
    assert "top 2 of 7 groups" in header
    assert len(conns) == 2
    _, peers = _section(result.stdout, "== peers of ESTAB")
    assert peers == [["3", "203.0.113.9"], ["2", "192.0.2.10"]]


def test_socket_summary_netstat(tmp_path):
    result = _run_socket_summary_cmd(tmp_path, {"netstat": _fake_program(NETSTAT_TANP)})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[0] == mcp_ssh.SOCKET_SUMMARY_NO_SS_NOTE
    assert "== ss -s" not in result.stdout
    _, states = _section(result.stdout, "== TCP sockets by state")
    assert states == [["3", "ESTAB"], ["2", "LISTEN"], ["1", "CLOSE-WAIT"], ["1", "FIN-WAIT-2"], ["1", "TIME-WAIT"]]
    _, conns = _section(result.stdout, "== TCP connections")
    assert conns == [
        ["1", "CLOSE-WAIT", "out", "192.0.2.10:5432", "app"],
        ["1", "ESTAB", "in", ":22", "sshd"],
        ["1", "ESTAB", "in", ":22", "sshd-session"],
        ["1", "ESTAB", "out", "192.0.2.10:5432", "app"],
        ["1", "FIN-WAIT-2", "out", "192.0.2.10:5432", "-"],
        ["1", "TIME-WAIT", "out", "192.0.2.10:5432", "-"],
    ]
    _, peers = _section(result.stdout, "== peers of ESTAB")
    assert peers == [["2", "203.0.113.9"], ["1", "192.0.2.10"]]


def test_socket_summary_ss_failure_is_not_hidden(tmp_path):
    ss = 'if [ "$1" = -s ]; then echo "ss: boom" >&2; exit 2; fi'
    result = _run_socket_summary_cmd(tmp_path, {"ss": ss})
    assert result.returncode == 2
    assert result.stdout == "== ss -s\n"
    assert "ss: boom" in result.stderr


def test_socket_summary_ss_tanp_failure_is_not_hidden(tmp_path):
    ss = f'if [ "$1" = -s ]; then {_fake_program(SS_S)}; else echo "ss: tanp boom" >&2; exit 3; fi'
    result = _run_socket_summary_cmd(tmp_path, {"ss": ss})
    assert result.returncode == 3
    assert "== TCP" not in result.stdout
    assert "ss: tanp boom" in result.stderr


def test_socket_summary_neither_ss_nor_netstat(tmp_path):
    result = _run_socket_summary_cmd(tmp_path, {})
    assert result.returncode == 127
    assert "neither ss nor netstat" in result.stderr
    assert "== TCP" not in result.stdout


def test_socket_summary_not_root_note_comes_first(tmp_path):
    result = _run_socket_summary_cmd(tmp_path, {"ss": _ss(), "id": "echo 1000"})
    lines = result.stdout.splitlines()
    assert lines[lines.index("") + 1] == mcp_ssh.LISTENING_SOCKETS_PLAIN_NOTE
    assert lines[lines.index("") + 2] == "== TCP sockets by state"


# ============================================================
# get_tcp_connections — raw ss -tanp / netstat -tanp lines, filtered and capped on the host
# ============================================================

def _tcp_connections(tmp_path, programs, state=None, tcp_port=None, lines=200):
    return _run_socket_cmd(tmp_path, programs, mcp_ssh.tcp_connections_cmd(state, tcp_port, lines))


def _ss_lines(*starts):
    """The SS_TANP lines that start with the given text, in order, after the header."""
    rows = SS_TANP.splitlines()
    return [rows[0]] + [r for r in rows[1:] if r.startswith(starts)]


def test_tcp_connections_sends_command(mock_run_ssh_command):
    mcp_ssh.get_tcp_connections(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.tcp_connections_cmd(None, None, 200)
    mcp_ssh.get_tcp_connections(host="h", user="u", state="CLOSE-WAIT", tcp_port=80, lines=5, port=2222)
    args = mock_run_ssh_command.call_args[0]
    assert args[2] == mcp_ssh.tcp_connections_cmd("close-wait", 80, 5)
    assert args[3] == 2222  # port stays the SSH port
    mcp_ssh.get_tcp_connections(host="h", user="u", state="all")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.tcp_connections_cmd(None, None, 200)


@pytest.mark.parametrize("args", [
    {"state": "estab"}, {"state": "time_wait"}, {"state": "closed"}, {"state": 1}, {"state": ""},
    {"tcp_port": 0}, {"tcp_port": 65536}, {"tcp_port": True}, {"tcp_port": "80"},
    {"lines": 0}, {"lines": 1001}, {"lines": "10"},
])
def test_tcp_connections_invalid_arguments_rejected(args, mock_run_ssh_command):
    result = mcp_ssh.get_tcp_connections(host="h", user="u", **args)
    assert result["ok"] is False
    mock_run_ssh_command.assert_not_called()


def test_tcp_connections_all(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": _ss()})
    assert result.returncode == 0, result.stderr
    assert result.stdout == SS_TANP


def test_tcp_connections_state(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": _ss()}, state="established")
    assert result.stdout.splitlines() == _ss_lines("ESTAB")
    result = _tcp_connections(tmp_path / "2", {"ss": _ss()}, state="listening")
    assert result.stdout.splitlines() == _ss_lines("LISTEN")


def test_tcp_connections_port_matches_local_or_peer(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": _ss()}, tcp_port=5432)
    assert [r.split()[0] for r in result.stdout.splitlines()[1:]] == ["ESTAB", "ESTAB", "TIME-WAIT"]
    result = _tcp_connections(tmp_path / "2", {"ss": _ss()}, state="established", tcp_port=22)
    assert len(result.stdout.splitlines()) == 1 + 2
    # no partial match: 22 is not 2222 or 50022
    result = _tcp_connections(tmp_path / "3", {"ss": _ss()}, tcp_port=2)
    assert result.stdout.splitlines()[1:] == ["# no TCP socket matches"]


def test_tcp_connections_lines_cap(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": _ss()}, state="established", lines=2)
    lines = result.stdout.splitlines()
    assert lines[:3] == _ss_lines("ESTAB")[:3]
    assert lines[3] == "# showing the first 2 of 7 matching sockets: narrow with state / port, or raise lines"
    assert len(lines) == 4


def test_tcp_connections_netstat(tmp_path):
    programs = {"netstat": _fake_program(NETSTAT_TANP)}
    result = _tcp_connections(tmp_path, programs, state="fin-wait-2")
    rows = NETSTAT_TANP.splitlines()
    assert result.stdout.splitlines() == [mcp_ssh.TCP_CONNECTIONS_NO_SS_NOTE, rows[1]] + [
        r for r in rows if "FIN_WAIT2" in r]
    result = _tcp_connections(tmp_path / "2", programs, state="established", tcp_port=22)
    assert result.stdout.splitlines()[2:] == [r for r in rows if "ESTABLISHED" in r and ":22 " in r]


def test_socket_tools_count_a_repeated_line_once(tmp_path):
    rows = NETSTAT_TANP.splitlines()
    repeated = "\n".join(rows + [rows[3]]) + "\n"  # the first ESTABLISHED row, printed again
    programs = {"netstat": _fake_program(repeated)}
    result = _tcp_connections(tmp_path, programs, state="established")
    assert result.stdout.splitlines()[2:] == [r for r in rows if "ESTABLISHED" in r]
    result = _run_socket_summary_cmd(tmp_path / "2", programs)
    _, states = _section(result.stdout, "== TCP sockets by state")
    assert ["3", "ESTAB"] in states


def test_tcp_connections_not_root_note_comes_first(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": _ss(), "id": "echo 1000"}, state="close-wait")
    assert result.stdout.splitlines() == [mcp_ssh.LISTENING_SOCKETS_PLAIN_NOTE] + _ss_lines("CLOSE-WAIT")


def test_tcp_connections_failure_is_not_hidden(tmp_path):
    result = _tcp_connections(tmp_path, {"ss": "echo 'ss: boom' >&2; exit 3"})
    assert result.returncode == 3
    assert result.stdout == ""
    assert "ss: boom" in result.stderr


def test_tcp_connections_neither_ss_nor_netstat(tmp_path):
    result = _tcp_connections(tmp_path, {})
    assert result.returncode == 127
    assert result.stdout == ""


# ============================================================
# get_lsblk — lsblk, or the same columns from /sys/block without util-linux
# ============================================================

def _make_block_device(sys_block, name, dev, sectors, removable="0", ro="0", dm_name=None, partitions=()):
    """partitions: (name, maj:min, sectors, ro) tuples."""
    d = sys_block / name
    d.mkdir(parents=True)
    for f, v in {"dev": dev, "size": sectors, "removable": removable, "ro": ro}.items():
        (d / f).write_text(v + "\n")
    if dm_name:
        (d / "dm").mkdir()
        (d / "dm" / "name").write_text(dm_name + "\n")
    for pname, pdev, psectors, pro in partitions:
        p = d / pname
        p.mkdir()
        for f, v in {"dev": pdev, "size": psectors, "ro": pro, "partition": "1"}.items():
            (p / f).write_text(v + "\n")
    # not a partition: holds no "partition" file
    (d / "queue").mkdir()


def _run_lsblk_cmd(tmp_path, programs=None, mounts="", swaps=None):
    """Runs the command against a fake /sys/block and /proc, with only the given fake programs
    (name -> script body) and the real awk on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "awk").symlink_to(shutil.which("awk"))
    for name, body in (programs or {}).items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "mounts").write_text(mounts)
    if swaps is not None:
        (proc / "swaps").write_text(swaps)
    cmd = mcp_ssh.lsblk_cmd(str(tmp_path / "block"), str(proc))
    return subprocess.run(
        ["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)},
    )


def test_lsblk_sends_command(mock_run_ssh_command):
    mcp_ssh.get_lsblk(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.lsblk_cmd()


def test_lsblk_uses_util_linux(tmp_path):
    result = _run_lsblk_cmd(tmp_path, {"lsblk": 'echo "args: [$*] LC_ALL=${LC_ALL-unset}"'})
    assert result.returncode == 0
    # the host's locale: in the C locale lsblk draws its tree in ASCII
    assert result.stdout == "args: [] LC_ALL=unset\n"


def test_lsblk_failure_is_not_hidden(tmp_path):
    result = _run_lsblk_cmd(tmp_path, {"lsblk": "echo 'lsblk: boom' >&2; exit 32"})
    assert result.returncode == 32
    assert result.stdout == ""
    assert "lsblk: boom" in result.stderr


def test_lsblk_without_util_linux_reads_sysfs(tmp_path):
    block = tmp_path / "block"
    _make_block_device(block, "vda", "253:0", "20971520", partitions=[
        ("vda1", "253:1", "18872320", "0"), ("vda15", "253:15", "217088", "0"),
    ])
    _make_block_device(block, "vdb", "253:16", "976", ro="1")
    _make_block_device(block, "dm-0", "252:0", "2097152", dm_name="vg-swap")
    _make_block_device(block, "sr0", "11:0", "3", removable="1")
    _make_block_device(block, "loop0", "7:0", "0")
    _make_block_device(block, "ram0", "1:0", "8192")
    mounts = (
        "/dev/vda1 / ext4 rw,relatime 0 0\n"
        "/dev/vda1 /var/lib/docker ext4 rw,relatime 0 0\n"
        "/dev/vda15 /boot/efi vfat rw 0 0\n"
        "proc /proc proc rw 0 0\n"
    )
    swaps = "Filename\tType\tSize\tUsed\tPriority\n/dev/mapper/vg-swap partition 1048572 0 -2\n"
    result = _run_lsblk_cmd(tmp_path, mounts=mounts, swaps=swaps)
    assert result.returncode == 0, result.stderr
    rows = [line.split() for line in result.stdout.splitlines()]
    assert result.stdout.splitlines()[0] == mcp_ssh.LSBLK_NO_UTIL_LINUX_HEADER
    assert rows[1] == ["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"]
    assert rows[2:] == [
        ["vg-swap", "252:0", "0", "1G", "0", "dm", "[SWAP]"],
        ["sr0", "11:0", "1", "1.5K", "0", "disk"],
        ["vda", "253:0", "0", "10G", "0", "disk"],
        ["`-vda1", "253:1", "0", "9G", "0", "part", "/,/var/lib/docker"],
        ["`-vda15", "253:15", "0", "106M", "0", "part", "/boot/efi"],
        ["vdb", "253:16", "0", "488K", "1", "disk"],
    ]


def test_lsblk_without_util_linux_no_devices(tmp_path):
    (tmp_path / "block").mkdir()
    result = _run_lsblk_cmd(tmp_path)  # and no /proc/swaps: no swap support
    assert result.returncode == 0
    assert result.stdout.splitlines()[2:] == [mcp_ssh.LSBLK_NO_DEVICES]


# ============================================================
# get_lspci — lspci -nnk, or one line per device from sysfs without pciutils
# ============================================================

def _make_pci_device(sysfs, slot, cls, ven, dev, driver=None, subsystem=("0x1af4", "0x0001")):
    d = sysfs / slot
    d.mkdir(parents=True)
    (d / "class").write_text(cls + "\n")
    (d / "vendor").write_text(ven + "\n")
    (d / "device").write_text(dev + "\n")
    if subsystem:
        (d / "subsystem_vendor").write_text(subsystem[0] + "\n")
        (d / "subsystem_device").write_text(subsystem[1] + "\n")
    if driver:
        drv_dir = sysfs.parent / "drivers" / driver
        drv_dir.mkdir(parents=True, exist_ok=True)
        (d / "driver").symlink_to(drv_dir)


def _run_lspci_cmd(tmp_path, programs=None, sysfs=None):
    """Runs the command against a fake sysfs directory, with only the given fake programs
    (name -> script body) and the real grep, basename and readlink on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("grep", "basename", "readlink"):
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, body in (programs or {}).items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    cmd = mcp_ssh.lspci_cmd(str(sysfs or tmp_path / "devices"))
    return subprocess.run(
        ["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)},
    )


def test_lspci_sends_command(mock_run_ssh_command):
    mcp_ssh.get_lspci(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.lspci_cmd()


def test_lspci_uses_pciutils(tmp_path):
    result = _run_lspci_cmd(tmp_path, {"lspci": 'echo "args: $* LC_ALL=$LC_ALL"'})
    assert result.returncode == 0
    assert result.stdout == "args: -nnk LC_ALL=C\n"


def test_lspci_failure_is_not_hidden(tmp_path):
    result = _run_lspci_cmd(tmp_path, {"lspci": "echo 'pcilib: boom' >&2; exit 1"})
    assert result.returncode == 1
    assert result.stdout == ""
    assert "pcilib: boom" in result.stderr


def test_lspci_without_pciutils_reads_sysfs(tmp_path):
    sysfs = tmp_path / "devices"
    _make_pci_device(sysfs, "0000:00:00.0", "0x060000", "0x8086", "0x1237", subsystem=None)
    _make_pci_device(sysfs, "0000:00:03.0", "0x020000", "0x1af4", "0x1000", driver="virtio-pci")
    _make_pci_device(sysfs, "0000:00:05.0", "0x7f0000", "0x1234", "0x5678")
    result = _run_lspci_cmd(tmp_path, sysfs=sysfs)
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        mcp_ssh.LSPCI_NO_PCIUTILS_HEADER,
        "0000:00:00.0 Bridge [0600]: [8086:1237], driver: none",
        "0000:00:03.0 Network controller [0200]: [1af4:1000] (subsystem [1af4:0001]), driver: virtio-pci",
        "0000:00:05.0 Unknown class [7f00]: [1234:5678] (subsystem [1af4:0001]), driver: none",
    ]


def test_lspci_busybox_lspci_uses_sysfs(tmp_path):
    sysfs = tmp_path / "devices"
    _make_pci_device(sysfs, "0000:00:03.0", "0x010802", "0x1b36", "0x0010", driver="nvme")
    busybox = 'if [ "$1" = --help ]; then echo "BusyBox v1.36.1 multi-call binary." >&2; exit 1; fi; echo called'
    result = _run_lspci_cmd(tmp_path, {"lspci": busybox}, sysfs=sysfs)
    assert result.returncode == 0
    assert "called" not in result.stdout
    assert result.stdout.splitlines()[1] == (
        "0000:00:03.0 Mass storage controller [0108]: [1b36:0010] (subsystem [1af4:0001]), driver: nvme"
    )


@pytest.mark.parametrize("make_dir", [True, False])
def test_lspci_no_pci_bus(tmp_path, make_dir):
    sysfs = tmp_path / "devices"
    if make_dir:
        sysfs.mkdir()
    result = _run_lspci_cmd(tmp_path, sysfs=sysfs)
    assert result.returncode == 0
    assert result.stdout.splitlines() == [mcp_ssh.LSPCI_NO_PCIUTILS_HEADER, mcp_ssh.LSPCI_NO_DEVICES]


# ============================================================
# get_lsusb — lsusb and lsusb -t, or one line per device from sysfs without usbutils
# ============================================================

def _make_usb_device(sysfs, name, bus, num, ven, prod, speed="12", strings=None, interfaces=None):
    """interfaces: interface name -> driver name (None: no driver bound)."""
    d = sysfs / name
    d.mkdir(parents=True)
    for f, v in {"busnum": bus, "devnum": num, "idVendor": ven, "idProduct": prod,
                 "speed": speed, **(strings or {})}.items():
        if v is not None:
            (d / f).write_text(v + "\n")
    for intf, driver in (interfaces or {}).items():
        i = d / intf
        i.mkdir()
        if driver:
            drv_dir = sysfs.parent / "drivers" / driver
            drv_dir.mkdir(parents=True, exist_ok=True)
            (i / "driver").symlink_to(drv_dir)
        # sysfs lists interfaces next to devices too
        (sysfs / intf).symlink_to(i)
    return d


def _run_lsusb_cmd(tmp_path, programs=None, sysfs=None):
    """Runs the command against a fake sysfs directory, with only the given fake programs
    (name -> script body) and the real grep, basename and readlink on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("grep", "basename", "readlink"):
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, body in (programs or {}).items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    cmd = mcp_ssh.lsusb_cmd(str(sysfs or tmp_path / "devices"))
    return subprocess.run(
        ["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)},
    )


def test_lsusb_sends_command(mock_run_ssh_command):
    mcp_ssh.get_lsusb(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.lsusb_cmd()


def test_lsusb_uses_usbutils(tmp_path):
    result = _run_lsusb_cmd(tmp_path, {"lsusb": 'echo "args: [$*] LC_ALL=$LC_ALL"'})
    assert result.returncode == 0
    assert result.stdout == "args: [] LC_ALL=C\n\nargs: [-t] LC_ALL=C\n"


def test_lsusb_failure_is_not_hidden(tmp_path):
    result = _run_lsusb_cmd(tmp_path, {"lsusb": "echo 'unable to initialize usb spec' >&2; exit 1"})
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.count("unable to initialize usb spec") == 1


def test_lsusb_without_usbutils_reads_sysfs(tmp_path):
    sysfs = tmp_path / "devices"
    _make_usb_device(sysfs, "1-1", "1", "2", "0627", "0001",
                     strings={"manufacturer": "QEMU", "product": "QEMU USB Tablet", "serial": "42"},
                     interfaces={"1-1:1.0": "usbhid", "1-1:1.1": "usbhid", "1-1:1.2": None})
    _make_usb_device(sysfs, "2-1", "2", "3", "abcd", "1234", speed="480", strings={"product": "Disk"},
                     interfaces={"2-1:1.0": "usb-storage"})
    _make_usb_device(sysfs, "usb1", "1", "1", "1d6b", "0001",
                     strings={"manufacturer": "Linux 6.8.0 uhci_hcd", "product": "UHCI Host Controller"},
                     interfaces={"1-0:1.0": "hub"})
    _make_usb_device(sysfs, "usb2", "2", "1", "1d6b", "0002", speed=None)
    result = _run_lsusb_cmd(tmp_path, sysfs=sysfs)
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        mcp_ssh.LSUSB_NO_USBUTILS_HEADER,
        "Bus 001 Device 002: ID 0627:0001 QEMU QEMU USB Tablet, speed 12 Mbit/s, drivers: usbhid",
        "Bus 002 Device 003: ID abcd:1234 Disk, speed 480 Mbit/s, drivers: usb-storage",
        "Bus 001 Device 001: ID 1d6b:0001 Linux 6.8.0 uhci_hcd UHCI Host Controller, speed 12 Mbit/s, drivers: hub",
        "Bus 002 Device 001: ID 1d6b:0002, speed ? Mbit/s, drivers: none",
    ]
    assert "42" not in result.stdout


def test_lsusb_busybox_lsusb_uses_sysfs(tmp_path):
    sysfs = tmp_path / "devices"
    _make_usb_device(sysfs, "usb1", "1", "1", "1d6b", "0001", interfaces={"1-0:1.0": "hub"})
    busybox = 'if [ "$1" = --help ]; then echo "BusyBox v1.36.1 multi-call binary." >&2; exit 1; fi; echo called'
    result = _run_lsusb_cmd(tmp_path, {"lsusb": busybox}, sysfs=sysfs)
    assert result.returncode == 0
    assert "called" not in result.stdout
    assert result.stdout.splitlines()[1] == "Bus 001 Device 001: ID 1d6b:0001, speed 12 Mbit/s, drivers: hub"


@pytest.mark.parametrize("make_dir", [True, False])
def test_lsusb_no_usb(tmp_path, make_dir):
    sysfs = tmp_path / "devices"
    if make_dir:
        sysfs.mkdir()
    result = _run_lsusb_cmd(tmp_path, sysfs=sysfs)
    assert result.returncode == 0
    assert result.stdout.splitlines() == [mcp_ssh.LSUSB_NO_USBUTILS_HEADER, mcp_ssh.LSUSB_NO_DEVICES]


# ============================================================
# get_iostat / get_mpstat — sysstat, or computed from /proc
# ============================================================

def _sampling_env(tmp_path, programs=None, snapshots=None):
    """Sets up a fake bin dir with only the given fake programs (name -> script body) and
    the real tools the commands use. With snapshots (list of {file name: content}), the fake
    proc dir starts at the first one and the fake sleep moves it on to the next."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("awk", "grep", "cat", "tr", "ls", "cp"):
        (bin_dir / name).symlink_to(shutil.which(name))
    programs = dict(programs or {})
    proc_dir = tmp_path / "proc"
    sys_block = tmp_path / "sys_block"
    proc_dir.mkdir()
    sys_block.mkdir()
    for name in ("vda", "vdb", "loop0"):
        (sys_block / name).mkdir()
    if snapshots:
        for i, snap in enumerate(snapshots):
            snap_dir = tmp_path / f"snap{i}"
            snap_dir.mkdir()
            for name, content in snap.items():
                (snap_dir / name).write_text(content)
                if i == 0:
                    (proc_dir / name).write_text(content)
        (tmp_path / "n").write_text("0")
        programs.setdefault("sleep", (
            f"n=$(cat {tmp_path}/n); n=$((n + 1)); echo $n > {tmp_path}/n; "
            f"cp {tmp_path}/snap$n/* {proc_dir}/"
        ))
    for name, body in programs.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return bin_dir, str(proc_dir), str(sys_block)


def _run(cmd, bin_dir):
    return subprocess.run(["/bin/bash", "-c", cmd], capture_output=True, text=True,
                          env={"PATH": str(bin_dir)})


@pytest.mark.parametrize("tool, builder", [
    (mcp_ssh.get_iostat, mcp_ssh.iostat_cmd),
    (mcp_ssh.get_mpstat, mcp_ssh.mpstat_cmd),
])
def test_sampling_tools_send_command(tool, builder, mock_run_ssh_command):
    tool(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == builder(3, 1)
    tool(host="h", user="u", samples=5, interval=2, timeout=30)
    assert mock_run_ssh_command.call_args[0][2] == builder(5, 2)


@pytest.mark.parametrize("tool", [mcp_ssh.get_iostat, mcp_ssh.get_mpstat])
@pytest.mark.parametrize("kwargs, expected", [
    ({"samples": 0}, "samples"),
    ({"samples": 31}, "samples"),
    ({"samples": True}, "samples"),
    ({"samples": "3"}, "samples"),
    ({"interval": 0}, "interval"),
    ({"interval": 11}, "interval"),
    ({"interval": 1.5}, "interval"),
    ({"samples": 30, "interval": 2}, "set timeout to at least 65"),
])
def test_sampling_tools_invalid_args_rejected(tool, kwargs, expected, mock_run_ssh_command):
    result = tool(host="h", user="u", **kwargs)
    assert result["ok"] is False
    assert expected in result["error"]
    mock_run_ssh_command.assert_not_called()


def test_sampling_tools_long_sampling_allowed_with_larger_timeout(mock_run_ssh_command):
    mcp_ssh.get_iostat(host="h", user="u", samples=10, interval=2, timeout=25)
    mock_run_ssh_command.assert_called_once()


SYSSTAT_V = 'if [ "$1" = -V ]; then echo "sysstat version 12.6.1"; exit 0; fi; '


def test_iostat_sysstat_drops_loop_devices_and_squeezes_blank_lines(tmp_path):
    bin_dir, _, _ = _sampling_env(tmp_path, {"iostat": SYSSTAT_V + (
        'echo "args: $* LC_ALL=$LC_ALL S_TIME_FORMAT=$S_TIME_FORMAT"; echo; echo; '
        "echo 'Device r/s'; echo 'loop0 0.00'; echo 'ram0 0.00'; echo 'vda 1.00'; echo; echo; echo 'vdb 0.00'"
    )})
    result = _run(mcp_ssh.iostat_cmd(2, 1), bin_dir)
    assert result.returncode == 0
    assert result.stdout == (
        "args: -x -m -y 1 2 LC_ALL=C S_TIME_FORMAT=ISO\n\nDevice r/s\nvda 1.00\n\nvdb 0.00\n"
    )


def test_iostat_sysstat_failure_is_not_hidden(tmp_path):
    bin_dir, _, _ = _sampling_env(tmp_path, {"iostat": SYSSTAT_V + "echo 'iostat: boom' >&2; exit 2"})
    result = _run(mcp_ssh.iostat_cmd(2, 1), bin_dir)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "iostat: boom" in result.stderr


IOSTAT_SNAPSHOTS = [
    {
        "uptime": "100.00 50.00\n",
        "stat": "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0 0 0\nintr 1 2 3\n",
        "diskstats": (
            "   7       0 loop0 1 0 8 1 0 0 0 0 0 1 1\n"
            " 253       0 vda 10 0 80 10 20 0 160 40 0 100 50\n"
            " 253       1 vda1 10 0 80 10 20 0 160 40 0 100 50\n"
            " 253      16 vdb 5 0 40 5 0 0 0 0 0 5 5\n"
        ),
    },
    {
        # 2 seconds later
        "uptime": "102.00 51.00\n",
        # user +100, system +30, irq +10, softirq +10, idle +50: 200 jiffies
        "stat": "cpu  200 0 130 850 0 10 10 0 0 0\ncpu0 200 0 130 850 0 10 10 0 0 0\nintr 1 2 3\n",
        "diskstats": (
            "   7       0 loop0 900 0 8000 900 0 0 0 0 0 900 900\n"
            # reads +20 (4096 sectors, 100 ms), writes +40 (8192 sectors, 40 ms),
            # busy +1000 ms, weighted +3000 ms
            " 253       0 vda 30 0 4176 110 60 0 8352 80 0 1100 3050\n"
            " 253       1 vda1 999 0 999 999 999 0 999 999 0 999 999\n"
            " 253      16 vdb 5 0 40 5 0 0 0 0 0 5 5\n"
        ),
    },
]
IOSTAT_ROW = "%-12s %8.2f %9.2f %7.2f %7.2f %9.2f %7.2f %7.2f %7.2f"


def test_iostat_without_sysstat_computes_from_proc(tmp_path):
    bin_dir, proc_dir, sys_block = _sampling_env(tmp_path, snapshots=IOSTAT_SNAPSHOTS)
    result = _run(mcp_ssh.iostat_cmd(1, 1, proc_dir, sys_block), bin_dir)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == (
        "# sysstat is not installed (BusyBox iostat, if any, has no await or %util): "
        "computed from /proc/stat and /proc/diskstats, 1 report(s) 1s apart"
    )
    assert lines[2:] == [
        "avg-cpu:  %user   %nice %system %iowait  %steal   %idle",
        "         %7.2f %7.2f %7.2f %7.2f %7.2f %7.2f" % (50, 0, 25, 0, 0, 25),
        "",
        "Device            r/s     rMB/s r_await     w/s     wMB/s w_await  aqu-sz   %util",
        # vda1 is a partition (not in /sys/block) and loop0 is left out
        IOSTAT_ROW % ("vda", 10, 1, 5, 20, 2, 1, 1.5, 50),
        IOSTAT_ROW % ("vdb", 0, 0, 0, 0, 0, 0, 0, 0),
        "",
    ]


def test_iostat_busybox_iostat_uses_proc(tmp_path):
    bin_dir, proc_dir, sys_block = _sampling_env(tmp_path, {
        "iostat": "echo 'iostat: unrecognized option: V' >&2; echo 'BusyBox v1.37.0' >&2; exit 1",
    }, snapshots=IOSTAT_SNAPSHOTS)
    result = _run(mcp_ssh.iostat_cmd(1, 1, proc_dir, sys_block), bin_dir)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("# sysstat is not installed")


def test_iostat_without_sysstat_one_report_per_sample(tmp_path):
    snapshots = IOSTAT_SNAPSHOTS + [{**IOSTAT_SNAPSHOTS[1], "uptime": "104.00 52.00\n"}]
    bin_dir, proc_dir, sys_block = _sampling_env(tmp_path, snapshots=snapshots)
    result = _run(mcp_ssh.iostat_cmd(2, 1, proc_dir, sys_block), bin_dir)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("avg-cpu:") == 2
    # nothing changed in the second interval
    assert IOSTAT_ROW % ("vda", 0, 0, 0, 0, 0, 0, 0, 0) in result.stdout


def test_iostat_without_sysstat_missing_proc_fails(tmp_path):
    bin_dir, _, sys_block = _sampling_env(tmp_path)
    result = _run(mcp_ssh.iostat_cmd(1, 1, str(tmp_path / "missing"), sys_block), bin_dir)
    assert result.returncode != 0


MPSTAT_SYSSTAT_OUTPUT = """Linux 6.8.0 (host) 	2026-11-22 	_x86_64_	(2 CPU)

15:42:01     CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle
15:42:02     all   10.00    0.00    0.00    0.00    0.00    0.00    1.00    0.00    0.00   89.00
15:42:02       0   20.00    0.00    0.00    0.00    0.00    0.00    1.00    0.00    0.00   79.00
15:42:02       1    0.00    0.00    0.00    0.00    0.00    0.00    1.00    0.00    0.00   99.00

15:42:02     CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle
15:42:03     all   30.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00   70.00
15:42:03       0   60.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00   40.00
15:42:03       1    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00  100.00

Average:     CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle
Average:     all   20.00    0.00    0.00    0.00    0.00    0.00    0.50    0.00    0.00   79.50
Average:       0   40.00    0.00    0.00    0.00    0.00    0.00    0.50    0.00    0.00   59.50
Average:       1    0.00    0.00    0.00    0.00    0.00    0.00    0.50    0.00    0.00   99.50
"""


def test_mpstat_sysstat_keeps_all_rows_and_average_block(tmp_path):
    (tmp_path / "mpstat.out").write_text(MPSTAT_SYSSTAT_OUTPUT)
    bin_dir, _, _ = _sampling_env(tmp_path, {"mpstat": SYSSTAT_V + (
        f'echo "args: $* LC_ALL=$LC_ALL S_TIME_FORMAT=$S_TIME_FORMAT" >&2; cat {tmp_path}/mpstat.out'
    )})
    result = _run(mcp_ssh.mpstat_cmd(2, 1), bin_dir)
    assert result.returncode == 0
    assert "args: -P ALL 1 2 LC_ALL=C S_TIME_FORMAT=ISO" in result.stderr
    lines = MPSTAT_SYSSTAT_OUTPUT.splitlines()
    assert result.stdout.splitlines() == [
        lines[0], "", lines[2], lines[3], lines[8], "", *lines[12:16],
    ]


def test_mpstat_sysstat_failure_is_not_hidden(tmp_path):
    bin_dir, _, _ = _sampling_env(tmp_path, {"mpstat": SYSSTAT_V + "echo 'mpstat: boom' >&2; exit 2"})
    result = _run(mcp_ssh.mpstat_cmd(2, 1), bin_dir)
    assert result.returncode == 2
    assert result.stdout == ""


def _stat(cpu0, cpu1):
    total = [a + b for a, b in zip(cpu0, cpu1)]
    return "".join(
        f"{name} {' '.join(map(str, values))}\n"
        for name, values in (("cpu ", total), ("cpu0", cpu0), ("cpu1", cpu1))
    ) + "intr 1 2 3\nctxt 5\n"


MPSTAT_SNAPSHOTS = [
    {"uptime": "100.00 50.00\n", "stat": _stat([100, 0, 50, 800, 0, 0, 0, 0, 0, 0],
                                               [100, 0, 50, 800, 0, 0, 0, 0, 0, 0])},
    # cpu0: user +90 (10 of it guest), system +10; cpu1: idle +100
    {"uptime": "101.00 51.00\n", "stat": _stat([190, 0, 60, 800, 0, 0, 0, 0, 10, 0],
                                               [100, 0, 50, 900, 0, 0, 0, 0, 0, 0])},
    # cpu0: idle +100; cpu1: user +100
    {"uptime": "102.00 52.00\n", "stat": _stat([190, 0, 60, 900, 0, 0, 0, 0, 10, 0],
                                               [200, 0, 50, 900, 0, 0, 0, 0, 0, 0])},
]
MPSTAT_ROW = "%-8s %5s" + " %7.2f" * 10


def _mpstat_row(label, cpu, usr=0, sys=0, guest=0, idle=0):
    return MPSTAT_ROW % (label, cpu, usr, 0, sys, 0, 0, 0, 0, guest, 0, idle)


def test_mpstat_without_sysstat_computes_from_proc(tmp_path):
    bin_dir, proc_dir, _ = _sampling_env(tmp_path, snapshots=MPSTAT_SNAPSHOTS)
    result = _run(mcp_ssh.mpstat_cmd(2, 1, proc_dir), bin_dir)
    assert result.returncode == 0, result.stderr
    header = "%-8s %5s    %%usr   %%nice    %%sys %%iowait    %%irq   %%soft  %%steal  %%guest  %%gnice   %%idle"
    assert result.stdout.splitlines() == [
        "# sysstat is not installed: computed from /proc/stat, 2 sample(s) 1s apart",
        header % ("Sample", "CPU"),
        _mpstat_row("1", "all", usr=40, sys=5, guest=5, idle=50),
        _mpstat_row("2", "all", usr=50, idle=50),
        "",
        header % ("Average:", "CPU"),
        _mpstat_row("Average:", "all", usr=45, sys=2.5, guest=2.5, idle=50),
        _mpstat_row("Average:", "0", usr=40, sys=5, guest=5, idle=50),
        _mpstat_row("Average:", "1", usr=50, idle=50),
    ]


def test_mpstat_without_sysstat_missing_proc_fails(tmp_path):
    bin_dir, _, _ = _sampling_env(tmp_path)
    result = _run(mcp_ssh.mpstat_cmd(1, 1, str(tmp_path / "missing")), bin_dir)
    assert result.returncode != 0


# ============================================================
# get_mount_problems — fstab against /proc/mounts and /proc/swaps, then findmnt --verify
# ============================================================

MOUNTS = """/dev/vda1 / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid 0 0
/dev/vda16 /boot ext4 rw,relatime 0 0
/dev/vdc /srv/my\\040data ext4 rw,relatime 0 0
/dev/vdd /data ext4 ro,relatime 0 0
/dev/vde /ro-wanted ext4 ro,relatime 0 0
/dev/vdf /stacked ext4 ro,relatime 0 0
/dev/vdg /stacked ext4 rw,relatime 0 0
"""
SWAPS_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
NO_VERIFY = ("# findmnt --verify is not available on this host (it needs util-linux 2.29+): "
             "fstab sources, mount points and filesystem types were not checked")
VERIFY_HEADER = "# findmnt --verify: would every fstab entry mount on the next boot? ([E] error, [W] warning)"


def _run_mount_problems(tmp_path, fstab, mounts=MOUNTS, swaps=SWAPS_HEADER, programs=None, uid="0"):
    """Runs the command against fake fstab, mounts, swaps and /dev/disk, with only the given
    fake programs (name -> script body) and the real tools it uses on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("awk", "cat", "tr", "readlink", "grep"):
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, body in {"id": f"echo {uid}", **(programs or {})}.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    swapfile = tmp_path / "swapfile"
    swapfile.write_text("")
    by_uuid = tmp_path / "dev_disk" / "by-uuid"
    by_uuid.mkdir(parents=True)
    (by_uuid / "aaaa-swap").symlink_to(swapfile)
    files = {"fstab": fstab, "mounts": mounts, "swaps": swaps}
    for name, content in files.items():
        if content is not None:
            (tmp_path / name).write_text(content.replace("@SWAPFILE@", str(swapfile)))
    cmd = mcp_ssh.mount_problems_cmd(
        str(tmp_path / "fstab"), str(tmp_path / "mounts"), str(tmp_path / "swaps"), str(tmp_path / "dev_disk"),
    )
    return subprocess.run(["/bin/bash", "-c", cmd], capture_output=True, text=True, env={"PATH": str(bin_dir)})


def test_mount_problems_finds_each_kind_of_problem(tmp_path):
    fstab = (
        "# comment\n\n"
        "LABEL=root / ext4 defaults 0 1\n"
        "LABEL=BOOT /boot/ ext4 defaults 0 2\n"          # trailing slash still matches
        "UUID=1 /srv/my\\040data ext4 defaults 0 2\n"    # escaped space matches /proc/mounts
        "UUID=2 /missing ext4 defaults 0 2\n"
        "UUID=3 /optional ext4 defaults,nofail 0 2\n"
        "/dev/sr0 /media/cd iso9660 noauto,ro 0 0\n"
        "UUID=4 /data ext4 defaults 0 2\n"               # mounted ro, wanted rw
        "UUID=5 /ro-wanted ext4 ro 0 2\n"                # mounted ro, wanted ro
        "UUID=6 /stacked ext4 defaults 0 2\n"            # the mount on top is rw
        "UUID=aaaa-swap none swap sw 0 0\n"              # resolves to a swap that is off
        "UUID=gone none swap sw 0 0\n"
        "@SWAPFILE@ none swap sw 0 0\n"                  # the same swap file by path
        "/x /y ignore defaults 0 0\n"
    )
    result = _run_mount_problems(tmp_path, fstab)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "# fstab entries compared with what is mounted now (/proc/mounts, /proc/swaps)",
        "NOT MOUNTED: UUID=2 /missing ext4 defaults",
        "NOT MOUNTED (nofail: the boot went on without it): UUID=3 /optional ext4 defaults,nofail",
        "READ-ONLY: UUID=4 /data ext4 defaults -- configured read-write but mounted read-only, "
        "usually remounted after I/O errors (errors=remount-ro): /dev/vdd /data ext4 ro,relatime 0 0",
        "SWAP NOT ACTIVE: UUID=aaaa-swap none swap sw",
        "SWAP NOT FOUND: UUID=gone none swap sw -- UUID=gone is not an existing device or file",
        f"SWAP NOT ACTIVE: {tmp_path}/swapfile none swap sw",
        "6 problem(s) (11 fstab entries checked; 2 skipped: noauto, type ignore or no mount point)",
        "",
        NO_VERIFY,
    ]


def test_mount_problems_active_swap_is_fine(tmp_path):
    fstab = "LABEL=root / ext4 defaults 0 1\nUUID=aaaa-swap none swap sw 0 0\n"
    swaps = SWAPS_HEADER + "@SWAPFILE@                               file\t\t1024\t\t0\t\t-2\n"
    result = _run_mount_problems(tmp_path, fstab, swaps=swaps)
    assert result.returncode == 0, result.stderr
    assert "no problems found (2 fstab entries checked)\n" in result.stdout


def test_mount_problems_healthy_host(tmp_path):
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n", swaps=None)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1] == "no problems found (1 fstab entries checked)"


def test_mount_problems_comments_only_fstab(tmp_path):
    result = _run_mount_problems(tmp_path, "# nothing here\n\n   \n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1] == "no problems found (0 fstab entries checked)"


def test_mount_problems_without_fstab(tmp_path):
    result = _run_mount_problems(tmp_path, None)
    assert result.returncode == 0
    assert result.stdout == f"# {tmp_path}/fstab does not exist: nothing is configured to be mounted at boot\n"


def test_mount_problems_unreadable_mounts_fails(tmp_path):
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n", mounts=None)
    assert result.returncode != 0


FINDMNT_FAKE = (
    'if [ "$1" = --help ]; then echo " -x, --verify  verify mount table content"; exit 0; fi; '
    'echo "findmnt $* uid=$(id -u)"; echo "0 parse errors, 1 error, 0 warnings" >&2; exit 1'
)
SUDO_AS_ROOT = 'shift; PATH="$PATH" "$@"'


def _verify_part(result):
    return result.stdout.split("\n\n", 1)[1].splitlines()


def test_mount_problems_verify_as_root(tmp_path):
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n", programs={"findmnt": FINDMNT_FAKE})
    assert result.returncode == 0, result.stderr
    assert _verify_part(result) == [
        VERIFY_HEADER,
        f"findmnt --verify --tab-file {tmp_path}/fstab uid=0",
        "0 parse errors, 1 error, 0 warnings",
    ]


def test_mount_problems_verify_through_sudo_keeps_findmnt_errors(tmp_path):
    # findmnt exits 1 for the problems it finds: that is its answer, not a sudo refusal
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n", uid="1000", programs={
        "findmnt": FINDMNT_FAKE, "sudo": 'shift; echo "via sudo: $*"; exit 1',
    })
    assert result.returncode == 0, result.stderr
    assert _verify_part(result) == [VERIFY_HEADER, f"via sudo: findmnt --verify --tab-file {tmp_path}/fstab"]


@pytest.mark.parametrize("programs", [
    {"sudo": "echo 'sudo: a password is required' >&2; exit 1"},
    {"doas": "echo 'doas: Operation not permitted' >&2; exit 1"},
    {},
])
def test_mount_problems_verify_falls_back_to_login_user(programs, tmp_path):
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n", uid="1000",
                                 programs={"findmnt": FINDMNT_FAKE, **programs})
    assert result.returncode == 0, result.stderr
    assert _verify_part(result) == [
        VERIFY_HEADER,
        mcp_ssh.MOUNT_PROBLEMS_VERIFY_PLAIN_NOTE,
        f"findmnt --verify --tab-file {tmp_path}/fstab uid=1000",
        "0 parse errors, 1 error, 0 warnings",
    ]
    assert "password is required" not in result.stdout
    assert "not permitted" not in result.stdout


def test_mount_problems_old_findmnt_without_verify(tmp_path):
    result = _run_mount_problems(tmp_path, "LABEL=root / ext4 defaults 0 1\n",
                                 programs={"findmnt": "echo ' -s, --fstab  search in static table'"})
    assert result.returncode == 0, result.stderr
    assert _verify_part(result) == [NO_VERIFY]


# ============================================================
# cron: the daemon check, get_crontab_tasks, get_cron_jobs
# ============================================================

def _fake_proc(tmp_path, processes, proc_mount_opts="rw,nosuid,nodev,noexec,relatime"):
    """A fake /proc with /proc/<pid>/comm for each (pid, name) and a mounts file."""
    proc = tmp_path / "proc"
    proc.mkdir()
    for pid, name in processes:
        (proc / str(pid)).mkdir()
        if name is not None:  # None: a process that ended between the glob and the read
            (proc / str(pid) / "comm").write_text(name + "\n")
    (proc / "self").mkdir()
    (proc / "mounts").write_text(f"proc /proc proc {proc_mount_opts} 0 0\n")
    return str(proc)


def _cron_bin(tmp_path, programs, uid="0"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("awk", "readlink", "ls", "grep", "tr", "sh"):
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, body in {"id": f'if [ "$1" = -un ]; then echo tester; else echo {uid}; fi', **programs}.items():
        f = bin_dir / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return bin_dir


def _run_daemon_check(tmp_path, processes, uid="0", **kwargs):
    proc = _fake_proc(tmp_path, processes, **kwargs)
    bin_dir = _cron_bin(tmp_path, {}, uid)
    return _run(mcp_ssh.cron_daemon_check_cmd(proc), bin_dir)


@pytest.mark.parametrize("name", mcp_ssh.CRON_DAEMON_NAMES)
def test_cron_daemon_found(name, tmp_path):
    result = _run_daemon_check(tmp_path, [(1, "systemd"), (612, name), (700, "sshd")])
    assert result.returncode == 0
    assert result.stdout == f"# cron daemon: running: {name} (pid 612)\n"


def test_cron_daemon_several_and_vanished_processes(tmp_path):
    result = _run_daemon_check(tmp_path, [(5, "cron"), (6, None), (7, "crond"), (8, "cronolog")])
    assert result.stdout == "# cron daemon: running: cron (pid 5), crond (pid 7)\n"
    assert result.stderr == ""


def test_cron_daemon_not_running(tmp_path):
    result = _run_daemon_check(tmp_path, [(1, "init"), (2, "sshd")])
    assert result.returncode == 0
    assert result.stdout.startswith("# cron daemon: NOT RUNNING")
    assert "scheduled jobs are not executed" in result.stdout


@pytest.mark.parametrize("opts", ["rw,hidepid=2", "rw,nosuid,hidepid=invisible,gid=5", "rw,hidepid=1"])
def test_cron_daemon_cannot_tell_under_hidepid(opts, tmp_path):
    result = _run_daemon_check(tmp_path, [(1, "init")], uid="1000", proc_mount_opts=opts)
    assert result.stdout.startswith("# cron daemon: cannot tell: /proc is mounted with hidepid")


def test_cron_daemon_hidepid_does_not_hide_from_root(tmp_path):
    result = _run_daemon_check(tmp_path, [(1, "init")], uid="0", proc_mount_opts="rw,hidepid=2")
    assert result.stdout.startswith("# cron daemon: NOT RUNNING")


def _run_crontab_tasks(tmp_path, crontab_body, uid="1000"):
    proc = _fake_proc(tmp_path, [(612, "cron")])
    programs = {} if crontab_body is None else {"crontab": crontab_body}
    bin_dir = _cron_bin(tmp_path, programs, uid)
    return _run(mcp_ssh.crontab_tasks_cmd(proc), bin_dir)


DAEMON_LINE = "# cron daemon: running: cron (pid 612)\n"


def test_crontab_tasks_lists_crontab(tmp_path):
    result = _run_crontab_tasks(tmp_path, "echo '0 2 * * * /backup.sh'")
    assert result.returncode == 0
    assert result.stdout == DAEMON_LINE + "0 2 * * * /backup.sh\n"


def test_crontab_tasks_empty_crontab(tmp_path):
    result = _run_crontab_tasks(tmp_path, "exit 0")
    assert result.returncode == 0
    assert result.stdout == DAEMON_LINE + "# the crontab of the login user (tester) is empty\n"


@pytest.mark.parametrize("message", [
    "no crontab for tester",                                   # Vixie cron, cronie
    "crontab: can't open 'tester': No such file or directory",  # BusyBox
])
def test_crontab_tasks_no_crontab_is_not_an_error(message, tmp_path):
    result = _run_crontab_tasks(tmp_path, f"echo \"{message}\" >&2; exit 1")
    assert result.returncode == 0
    assert result.stdout == DAEMON_LINE + "# no crontab for the login user (tester)\n"


@pytest.mark.parametrize("message", [
    "crontab: can't open 'tester': Permission denied",
    "You (tester) are not allowed to use this program (crontab)",
])
def test_crontab_tasks_real_failure_still_fails(message, tmp_path):
    result = _run_crontab_tasks(tmp_path, f"echo \"{message}\" >&2; exit 1")
    assert result.returncode == 1
    assert result.stdout == DAEMON_LINE
    assert message in result.stderr


def test_crontab_tasks_without_crontab_binary(tmp_path):
    result = _run_crontab_tasks(tmp_path, None)
    assert result.returncode == 127
    assert "crontab is not installed on this host" in result.stderr


def _cron_tree(tmp_path, files, symlinks=()):
    root = tmp_path / "root"
    for path, content in files.items():
        f = root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            f.mkdir(exist_ok=True)
        else:
            f.write_text(content)
    for link, target in symlinks:
        (root / link).parent.mkdir(parents=True, exist_ok=True)
        (root / link).symlink_to(target)
    return str(root)


def _run_cron_jobs(tmp_path, root, uid="0", programs=None):
    proc = _fake_proc(tmp_path, [(612, "cron")])
    bin_dir = _cron_bin(tmp_path, programs or {}, uid)
    return _run(mcp_ssh.cron_jobs_cmd(root, proc), bin_dir)


def test_cron_jobs_debian_layout(tmp_path):
    root = _cron_tree(tmp_path, {
        "etc/crontab": "# header\nSHELL=/bin/sh\n\n17 * * * * root run-parts /etc/cron.hourly\n",
        "etc/cron.d/sysstat": "PATH=/usr/bin\n5 * * * * root sa1\n",
        "etc/cron.d/.placeholder": "# not a job\n",
        "etc/cron.d/only-comments": "# nothing\n\n",
        "var/spool/cron/crontabs/alice": "# edit with crontab -e\nMAILTO=a@x\n0 2 * * * /home/alice/b.sh\n",
        "etc/cron.daily/logrotate": "#!/bin/sh\n",
        "etc/cron.daily/.placeholder": "",
        "etc/cron.weekly": None,
    })
    result = _run_cron_jobs(tmp_path, root)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "# cron daemon: running: cron (pid 612)",
        f"# {root}/etc/crontab",
        "SHELL=/bin/sh",
        "17 * * * * root run-parts /etc/cron.hourly",
        f"# {root}/etc/cron.d/only-comments",
        "# (only comments or empty lines)",
        f"# {root}/etc/cron.d/sysstat",
        "PATH=/usr/bin",
        "5 * * * * root sa1",
        f"# user crontab: alice ({root}/var/spool/cron/crontabs/alice)",
        "MAILTO=a@x",
        "0 2 * * * /home/alice/b.sh",
        "# run-parts directories (script names only)",
        f"{root}/etc/cron.daily: logrotate",
        f"{root}/etc/cron.weekly: (empty)",
    ]


def test_cron_jobs_rhel_layout(tmp_path):
    root = _cron_tree(tmp_path, {
        "var/spool/cron/bob": "*/5 * * * * /opt/bob/poll\n",
        "etc/anacrontab": "1 5 cron.daily run-parts /etc/cron.daily\n",
    })
    result = _run_cron_jobs(tmp_path, root)
    assert result.stdout.splitlines()[1:] == [
        f"# {root}/etc/anacrontab",
        "1 5 cron.daily run-parts /etc/cron.daily",
        f"# user crontab: bob ({root}/var/spool/cron/bob)",
        "*/5 * * * * /opt/bob/poll",
    ]


def test_cron_jobs_alpine_layout_read_once_through_symlink(tmp_path):
    root = _cron_tree(tmp_path, {
        "etc/crontabs/root": "*/15 * * * * run-parts /etc/periodic/15min\n",
        "etc/periodic/daily": None,
        "etc/periodic/15min/clean": "#!/bin/sh\n",
    }, symlinks=[("var/spool/cron/crontabs", "../../../etc/crontabs")])
    result = _run_cron_jobs(tmp_path, root)
    lines = result.stdout.splitlines()
    assert sum(line.startswith("# user crontab: root") for line in lines) == 1
    assert lines[1:] == [
        f"# user crontab: root ({root}/var/spool/cron/crontabs/root)",
        "*/15 * * * * run-parts /etc/periodic/15min",
        "# run-parts directories (script names only)",
        f"{root}/etc/periodic/15min: clean",
        f"{root}/etc/periodic/daily: (empty)",
    ]


def test_cron_jobs_caps_long_files(tmp_path):
    root = _cron_tree(tmp_path, {"etc/cron.d/generated": "".join(f"{i} * * * * job{i}\n" for i in range(250))})
    lines = _run_cron_jobs(tmp_path, root).stdout.splitlines()
    assert lines[2] == "0 * * * * job0"
    assert lines[-1] == "# ... 50 more lines not shown"
    assert len(lines) == 2 + mcp_ssh.CRON_JOBS_MAX_LINES_PER_FILE + 1


def test_cron_jobs_nothing_found(tmp_path):
    root = _cron_tree(tmp_path, {"etc/hostname": "h\n"})
    result = _run_cron_jobs(tmp_path, root)
    assert result.returncode == 0
    assert result.stdout.splitlines()[1:] == ["# no crontab files found"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file without read permission")
def test_cron_jobs_unreadable_file_is_reported(tmp_path):
    root = _cron_tree(tmp_path, {"etc/cron.d/secret": "0 * * * * x\n"})
    os.chmod(os.path.join(root, "etc/cron.d/secret"), 0)
    try:
        lines = _run_cron_jobs(tmp_path, root).stdout.splitlines()
    finally:
        os.chmod(os.path.join(root, "etc/cron.d/secret"), 0o600)
    assert lines[1:] == [f"# {root}/etc/cron.d/secret", f"# {root}/etc/cron.d/secret is not readable by tester"]


def test_cron_jobs_non_root_goes_through_sudo(tmp_path):
    root = _cron_tree(tmp_path, {"etc/crontab": "0 * * * * root x\n"})
    result = _run_cron_jobs(tmp_path, root, uid="1000", programs={"sudo": 'shift; echo "via sudo"; "$@"'})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1:3] == ["via sudo", f"# {root}/etc/crontab"]


def test_cron_jobs_sudo_refused_runs_plain_with_note(tmp_path):
    root = _cron_tree(tmp_path, {"etc/crontab": "0 * * * * root x\n"})
    result = _run_cron_jobs(tmp_path, root, uid="1000",
                            programs={"sudo": "echo 'sudo: a password is required' >&2; exit 1"})
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[1:] == [
        mcp_ssh.CRON_JOBS_PLAIN_NOTE, f"# {root}/etc/crontab", "0 * * * * root x",
    ]
    assert "password is required" not in result.stdout


# ============================================================
# get_journalctl_disk_usage — journalctl --disk-usage, as root when allowed
# ============================================================

def _run_journal_disk_usage_cmd(tmp_path, programs, uid="0"):
    """Runs the command with only the given fake programs (name -> script body) on PATH."""
    programs = {"id": f"echo {uid}", **programs}
    for name, body in programs.items():
        f = tmp_path / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "-c", mcp_ssh.JOURNAL_DISK_USAGE_CMD], capture_output=True, text=True,
        env={"PATH": str(tmp_path)},
    )


JOURNALCTL_FAKE = 'echo "journalctl $*"'
JOURNAL_PLAIN_NOTE = mcp_ssh.JOURNAL_DISK_USAGE_PLAIN_NOTE + "\n"


def test_journal_disk_usage_root_runs_directly(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {
        "journalctl": JOURNALCTL_FAKE, "sudo": 'shift; echo "via sudo: $*"',
    })
    assert result.returncode == 0
    assert result.stdout == "journalctl --disk-usage\n"


def test_journal_disk_usage_non_root_goes_through_sudo(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {
        "journalctl": JOURNALCTL_FAKE, "sudo": 'shift; echo "via sudo: $*"',
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == "via sudo: journalctl --disk-usage\n"


def test_journal_disk_usage_non_root_goes_through_doas(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {
        "journalctl": JOURNALCTL_FAKE, "doas": 'shift; echo "via doas: $*"',
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == "via doas: journalctl --disk-usage\n"


def test_journal_disk_usage_sudo_refused_runs_plain_with_note(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {
        "journalctl": JOURNALCTL_FAKE,
        "sudo": "echo 'sudo: a password is required' >&2; exit 1",
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == JOURNAL_PLAIN_NOTE + "journalctl --disk-usage\n"
    assert "password is required" not in result.stderr


def test_journal_disk_usage_no_sudo_or_doas_runs_plain_with_note(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {"journalctl": JOURNALCTL_FAKE}, uid="1000")
    assert result.returncode == 0
    assert result.stdout == JOURNAL_PLAIN_NOTE + "journalctl --disk-usage\n"


def test_journal_disk_usage_without_journalctl_says_so(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {"sudo": 'shift; echo "via sudo: $*"'}, uid="1000")
    assert result.returncode == 127
    assert result.stdout == ""
    assert "journalctl is not installed on this host" in result.stderr


def test_journal_disk_usage_failure_is_not_hidden(tmp_path):
    result = _run_journal_disk_usage_cmd(tmp_path, {
        "journalctl": "echo 'journalctl: boom' >&2; exit 1",
    })
    assert result.returncode == 1
    assert "journalctl: boom" in result.stderr


# ============================================================
# get_last_logins / get_failed_logins — command building (happy path)
# ============================================================

LAST_CHECK = "if ! command -v last >/dev/null 2>&1; then echo 'last is not installed on this host' >&2; exit 127; fi; "
LASTB_CHECK = "if ! command -v lastb >/dev/null 2>&1; then echo 'lastb is not installed on this host' >&2; exit 127; fi; "


def test_last_logins_uses_last(mock_run_ssh_command):
    mcp_ssh.get_last_logins(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == LAST_CHECK + (
        """out=$(last -F -n 50 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then printf '%s\\n' "$out"; """
        "elif last --help 2>&1 | grep -q BusyBox; then echo '# BusyBox: last (short times without the year)'; "
        "set -o pipefail; last | awk 'NR <= 51'; "
        """else printf '%s\\n' "$out" >&2; exit "$rc"; fi"""
    )


def test_failed_logins_uses_lastb(mock_run_ssh_command):
    mcp_ssh.get_failed_logins(host="h", user="u", lines=10)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == LASTB_CHECK + mcp_ssh.AS_ROOT_PREFIX + "$AS_ROOT lastb -F -n 10"


def test_last_logins_with_since(mock_run_ssh_command):
    mcp_ssh.get_last_logins(host="h", user="u", since="yesterday")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == LAST_CHECK + (
        """out=$(last -F -n 50 --since yesterday 2>&1); rc=$?; if [ "$rc" -eq 0 ]; then printf '%s\\n' "$out"; """
        "elif last --help 2>&1 | grep -q BusyBox; then "
        "echo 'last on this host is the BusyBox one and cannot filter by time; call without since' >&2; exit 2; "
        """else printf '%s\\n' "$out" >&2; exit "$rc"; fi"""
    )


def test_failed_logins_with_since(mock_run_ssh_command):
    mcp_ssh.get_failed_logins(host="h", user="u", since="1 hour ago")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == LASTB_CHECK + mcp_ssh.AS_ROOT_PREFIX + "$AS_ROOT lastb -F -n 50 --since -1h"


# ============================================================
# get_coredumps — command building (happy path)
# ============================================================

def test_coredumps_default_lists(mock_run_ssh_command):
    mcp_ssh.get_coredumps(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "set -o pipefail; coredumpctl list --no-pager" + tail_with_header(50)


def test_coredumps_list_with_pid_and_since(mock_run_ssh_command):
    mcp_ssh.get_coredumps(host="h", user="u", pid=1234, lines=5, since="2 hours ago")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "set -o pipefail; coredumpctl list --no-pager --since -2h 1234" + tail_with_header(5)


def test_coredumps_info_defaults_to_latest(mock_run_ssh_command):
    mcp_ssh.get_coredumps(host="h", user="u", command="info")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "coredumpctl info --no-pager -1"


def test_coredumps_info_for_pid(mock_run_ssh_command):
    mcp_ssh.get_coredumps(host="h", user="u", command="info", pid=1234)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "coredumpctl info --no-pager 1234"


# ==(========================================================
# get_list_of_files — command building (happy path)
# ==(========================================================

def test_list_files_command_building(mock_run_ssh_command):
    mcp_ssh.get_list_of_files(host="h", user="u", abs_path="/data")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith("ls /data ")
    assert "-lah" in cmd


def test_list_files_root_path(mock_run_ssh_command):
    mcp_ssh.get_list_of_files(host="h", user="u", abs_path="/")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "ls / -lah"


def test_list_files_default_path(mock_run_ssh_command):
    mcp_ssh.get_list_of_files(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "ls / -lah"


def test_list_files_quoted_path(mock_run_ssh_command):
    mcp_ssh.get_list_of_files(host="h", user="u", abs_path="/var/my dir")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "'/var/my dir'" in cmd


def test_list_files_success_exit_codes(mock_run_ssh_command):
    mcp_ssh.get_list_of_files(host="h", user="u", abs_path="/var")
    kwargs = mock_run_ssh_command.call_args[1]
    assert kwargs.get("success_exit_codes") == (0, 1)


# ==(========================================================
# get_list_of_files_with_filter — command building (happy path)
# ==(========================================================

def test_list_files_filter_command_building(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/data", filter=".log")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith("ls /data ")
    assert "-lah" in cmd
    assert "| grep" in cmd
    assert ".log" in cmd


def test_list_files_filter_root_path(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/", filter="etc")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "ls /" in cmd
    assert "| grep" in cmd


def test_list_files_filter_default_path(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", filter="test")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "ls /" in cmd


def test_list_files_filter_quoted_path_and_filter(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/var/my dir", filter="test file")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "'/var/my dir'" in cmd
    assert "'test file'" in cmd


def test_list_files_filter_success_exit_codes(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/var", filter="log")
    kwargs = mock_run_ssh_command.call_args[1]
    assert kwargs.get("success_exit_codes") == (0, 1)


def test_list_files_filter_empty_filter(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/data", filter="")
    mock_run_ssh_command.assert_called_once()


# ============================================================
# get_installed_packages — package manager detection chain
# ============================================================

def test_installed_packages_command_building(mock_run_ssh_command):
    mcp_ssh.get_installed_packages(host="h", user="u")
    mock_run_ssh_command.assert_called_once()
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "dpkg-query -W" in cmd
    assert "rpm -qa" in cmd
    assert "apk info -v" in cmd
    # dpkg is preferred over rpm (rpm can be installed on Debian too), rpm over apk
    assert cmd.index("dpkg-query -W") < cmd.index("rpm -qa") < cmd.index("apk info -v")


# ============================================================
# get_libc_version — glibc / musl detection
# ============================================================

def test_libc_version_command_building(mock_run_ssh_command):
    mcp_ssh.get_libc_version(host="h", user="u")
    mock_run_ssh_command.assert_called_once()
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "ls /lib/ld-musl-*" in cmd
    # musl's ldd writes the version to stderr
    assert "ldd --version 2>&1" in cmd

    assert mcp_ssh.LIBC_PACKAGE_MUSL_CMD in cmd
    assert mcp_ssh.LIBC_PACKAGE_GLIBC_CMD in cmd


def _run_libc_package_cmd(tmp_path, cmd, programs):
    """Runs cmd in bash with only the given fake programs (name -> script body) on PATH."""
    for name, body in programs.items():
        f = tmp_path / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "-c", cmd], capture_output=True, text=True,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
    )


def test_libc_package_glibc_from_dpkg(tmp_path):
    result = _run_libc_package_cmd(tmp_path, mcp_ssh.LIBC_PACKAGE_GLIBC_CMD, {
        "dpkg-query": "echo 'package: libc6:amd64 2.39-0ubuntu8.9'",
        "rpm": "echo 'package glibc is not installed'; exit 1",
    })
    assert result.returncode == 0
    assert result.stdout == "package: libc6:amd64 2.39-0ubuntu8.9\n"


def test_libc_package_glibc_from_rpm_when_dpkg_missing(tmp_path):
    result = _run_libc_package_cmd(tmp_path, mcp_ssh.LIBC_PACKAGE_GLIBC_CMD, {
        "dpkg-query": "exit 127",
        "rpm": "echo 'package: glibc 2.34-289.el9'",
    })
    assert result.returncode == 0
    assert result.stdout == "package: glibc 2.34-289.el9\n"


def test_libc_package_glibc_prints_nothing_without_package_manager(tmp_path):
    result = _run_libc_package_cmd(tmp_path, mcp_ssh.LIBC_PACKAGE_GLIBC_CMD, {
        "dpkg-query": "exit 127",
        # rpm reports a missing package on stdout; it must not leak into the output
        "rpm": "echo 'package glibc is not installed'; exit 1",
    })
    assert result.returncode == 0
    assert result.stdout == ""


def test_libc_package_musl_from_apk(tmp_path):
    result = _run_libc_package_cmd(tmp_path, mcp_ssh.LIBC_PACKAGE_MUSL_CMD, {
        "apk": "echo musl-1.2.6-r3",
    })
    assert result.returncode == 0
    assert result.stdout == "package: musl 1.2.6-r3\n"


def test_libc_package_musl_prints_nothing_without_apk(tmp_path):
    result = _run_libc_package_cmd(tmp_path, mcp_ssh.LIBC_PACKAGE_MUSL_CMD, {
        "apk": "exit 127",
    })
    assert result.returncode == 0
    assert result.stdout == ""

# ============================================================
# get_list_of_files_with_filter — the filter is a pattern, never grep options
# ============================================================

def test_list_of_files_with_filter_passes_filter_with_e(mock_run_ssh_command):
    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path="/var/log", filter="syslog")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "ls /var/log -lah | grep -e syslog "


def test_list_of_files_with_filter_dash_filter_is_not_grep_options(mock_run_ssh_command, tmp_path):
    """A filter like -rne. must not make grep recurse and print file contents."""
    listed = tmp_path / "listed"
    listed.mkdir()
    (listed / "-rne.txt").write_text("")
    (listed / "other.txt").write_text("")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".env").write_text("SECRET=planted\n")

    mcp_ssh.get_list_of_files_with_filter(host="h", user="u", abs_path=str(listed), filter="-rne.")
    cmd = mock_run_ssh_command.call_args[0][2]
    # GNU-style option order (ls PATH -lah) is not accepted by BSD ls on macOS
    cmd = cmd.replace(f"ls {listed} -lah", f"ls -lah {listed}")
    result = subprocess.run(["/bin/bash", "-c", cmd], capture_output=True, text=True, cwd=home)

    assert "SECRET" not in result.stdout
    assert "-rne.txt" in result.stdout
    assert "other.txt" not in result.stdout

# ============================================================
# get_hostname — uname -n with fallbacks, optional FQDN
# ============================================================

def _run_hostname_cmd(tmp_path, programs):
    """Runs the command with only the given fake programs (name -> script body) on PATH."""
    for name, body in programs.items():
        f = tmp_path / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "-c", mcp_ssh.HOSTNAME_CMD], capture_output=True, text=True,
        env={"PATH": str(tmp_path)},
    )


FAKE_TIMEOUT = 'shift; exec "$@"'
FAKE_HOSTNAME = 'if [ "$1" = -f ]; then echo web1.example.com; else echo web1; fi'


def test_hostname_with_fqdn(tmp_path):
    result = _run_hostname_cmd(tmp_path, {
        "uname": "echo web1", "timeout": FAKE_TIMEOUT, "hostname": FAKE_HOSTNAME,
    })
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\nfqdn: web1.example.com\n"


def test_hostname_without_hostname_program(tmp_path):
    result = _run_hostname_cmd(tmp_path, {"uname": "echo web1", "timeout": FAKE_TIMEOUT})
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\n"
    assert result.stderr == ""


def test_hostname_fqdn_lookup_fails(tmp_path):
    result = _run_hostname_cmd(tmp_path, {
        "uname": "echo web1", "timeout": FAKE_TIMEOUT,
        "hostname": "echo 'hostname: Name or service not known' >&2; exit 1",
    })
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\n"
    assert result.stderr == ""


def test_hostname_fqdn_lookup_times_out(tmp_path):
    result = _run_hostname_cmd(tmp_path, {
        "uname": "echo web1", "timeout": "exit 124", "hostname": FAKE_HOSTNAME,
    })
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\n"


def test_hostname_falls_back_to_hostname_program(tmp_path):
    result = _run_hostname_cmd(tmp_path, {
        "uname": "exit 1", "cat": "exit 1", "timeout": FAKE_TIMEOUT, "hostname": FAKE_HOSTNAME,
    })
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\nfqdn: web1.example.com\n"


def test_hostname_falls_back_to_proc(tmp_path):
    result = _run_hostname_cmd(tmp_path, {"uname": "exit 1", "cat": "echo web1"})
    assert result.returncode == 0
    assert result.stdout == "hostname: web1\n"


def test_hostname_nothing_works(tmp_path):
    result = _run_hostname_cmd(tmp_path, {})
    assert result.returncode == 1
    assert result.stdout == ""
    assert "could not read the hostname" in result.stderr

# ============================================================
# get_process_executable_files — /proc maps, then the owning packages
# ============================================================

PROCESS_EXECUTABLE_FILES_TOOLS = ("sh", "awk", "readlink", "xargs", "true")


def _run_process_executable_files_cmd(tmp_path, programs, uid="0"):
    """Runs the command against the real /proc, with the given fake programs (name -> script
    body) and the few real tools the script needs on PATH."""
    for name in PROCESS_EXECUTABLE_FILES_TOOLS:
        (tmp_path / name).symlink_to(shutil.which(name))
    programs = {"id": f"echo {uid}", **programs}
    for name, body in programs.items():
        f = tmp_path / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "-c", mcp_ssh.PROCESS_EXECUTABLE_FILES_CMD], capture_output=True, text=True,
        env={"PATH": str(tmp_path)},
    )


needs_proc = pytest.mark.skipif(not os.path.exists("/proc/self/maps"), reason="needs Linux /proc")
# Fake `sudo -n sh -c SCRIPT`: says so, then really runs the script.
SUDO_RUNS = 'shift; echo "# via sudo"; exec "$@"'
PROCESS_EXECUTABLE_FILES_NOTE = mcp_ssh.PROCESS_EXECUTABLE_FILES_PLAIN_NOTE + "\n"


def _parts(stdout):
    """(lines before the '# owners' line, that line, lines after it)."""
    lines = stdout.splitlines()
    split = next(i for i, line in enumerate(lines) if line.startswith("# owners"))
    return lines[:split], lines[split], lines[split + 1:]


@needs_proc
def test_process_executable_files_lists_processes_and_their_files(tmp_path):
    result = _run_process_executable_files_cmd(tmp_path, {})
    assert result.returncode == 0
    procs, owners_line, owners = _parts(result.stdout)
    assert owners_line == "# owners: unknown (no dpkg, rpm or apk package database)"
    assert owners == []
    assert all(line.split("\t")[0] in ("P", "F") for line in procs)
    process_lines = [line.split("\t") for line in procs if line.startswith("P\t")]
    assert process_lines and all(f[1].isdigit() and f[3].startswith("/") for f in process_lines)
    assert all(len(f) == 4 or f[4:] == ["deleted"] for f in process_lines)
    # every process has at least its own executable mapped
    assert sum(1 for line in procs if line.startswith("F\t/")) >= len(process_lines)


@needs_proc
def test_process_executable_files_dpkg_is_asked_for_both_usr_spellings(tmp_path):
    result = _run_process_executable_files_cmd(tmp_path, {
        "dpkg-query": 'shift; for f in "$@"; do echo "pkg:amd64: $f"; done; exit 1',
    })
    assert result.returncode == 0  # dpkg-query's "no owner" exit code is not the tool's
    procs, owners_line, owners = _parts(result.stdout)
    assert owners_line == "# owners: dpkg-query -S"
    asked = {line.split(": ", 1)[1] for line in owners}
    mapped = {line.split("\t")[1] for line in procs if line.startswith("F\t")}
    assert mapped <= asked
    for path in mapped:
        if path.startswith("/usr/lib/"):
            assert path[4:] in asked
        elif path.startswith("/lib/"):
            assert "/usr" + path in asked


@needs_proc
def test_process_executable_files_rpm_keeps_only_owners_of_mapped_files(tmp_path):
    bash = os.path.realpath("/bin/bash")
    result = _run_process_executable_files_cmd(tmp_path, {
        "rpm": f"printf 'bash\\t{bash}\\nbash\\t/etc/skel/.bashrc\\nother\\t/nonexistent\\n'",
    })
    assert result.returncode == 0
    _, owners_line, owners = _parts(result.stdout)
    assert owners_line == "# owners: package, file"
    assert owners == [f"bash\t{bash}"]


@needs_proc
def test_process_executable_files_non_root_goes_through_sudo(tmp_path):
    result = _run_process_executable_files_cmd(tmp_path, {"sudo": SUDO_RUNS}, uid="1000")
    assert result.returncode == 0
    assert result.stdout.startswith("# via sudo\nP\t")
    assert mcp_ssh.PROCESS_EXECUTABLE_FILES_PLAIN_NOTE not in result.stdout


@needs_proc
def test_process_executable_files_sudo_refused_runs_plain_with_note(tmp_path):
    result = _run_process_executable_files_cmd(tmp_path, {"sudo": SUDO_REFUSED}, uid="1000")
    assert result.returncode == 0
    assert result.stdout.startswith(PROCESS_EXECUTABLE_FILES_NOTE + "P\t")
    assert "password is required" not in result.stderr


def test_process_executable_files_only_the_proc_part_is_escalated():
    assert '$AS_ROOT sh -c "$PROC"' in mcp_ssh.PROCESS_EXECUTABLE_FILES_CMD
    assert mcp_ssh.PROCESS_EXECUTABLE_FILES_CMD.count("$AS_ROOT ") == 1
    for program in ("dpkg-query", "rpm ", "xargs", mcp_ssh.APK_DB_PATH):
        assert program not in mcp_ssh.PROCESS_EXECUTABLE_FILES_PROC_SCRIPT


# A process whose executable and libssl were replaced after it started (an upgrade), as the
# kernel shows it in /proc/<pid>/maps: address, permissions, offset, device, inode, path.
UPGRADED_MAPS = """\
55d0c0a00000-55d0c0a02000 r--p 00000000 fd:01 13059   /usr/sbin/nginx (deleted)
55d0c0a02000-55d0c0a06000 r-xp 00002000 fd:01 13059   /usr/sbin/nginx (deleted)
7f0000000000-7f0000001000 r-xp 00000000 fd:01 2000    /usr/lib/x86_64-linux-gnu/libc.so.6
7f0000001000-7f0000002000 r--p 00001000 fd:01 2000    /usr/lib/x86_64-linux-gnu/libc.so.6
7f0000002000-7f0000003000 r-xp 00000000 fd:01 3000    /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f0000003000-7f0000004000 r-xp 00000000 00:01 4000    /memfd:doublemapper (deleted)
7f0000004000-7f0000005000 rw-s 00000000 fd:01 5000    /var/log/nginx/access.log (deleted)
7f0000005000-7f0000006000 r--p 00000000 fd:01 6000    /usr/share/zoneinfo/UTC
7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0       [vdso]
"""
CURRENT_MAPS = """\
5600000000-5600001000 r-xp 00000000 fd:01 7000   /usr/sbin/sshd
7f0000000000-7f0000001000 r-xp 00000000 fd:01 2000   /usr/lib/x86_64-linux-gnu/libc.so.6
"""


def _run_proc_script(tmp_path, processes):
    """Runs PROCESS_EXECUTABLE_FILES_PROC_SCRIPT on a fake /proc: {pid: (comm, exe link target, maps)}."""
    proc = tmp_path / "proc"
    for pid, (comm, exe, maps) in processes.items():
        d = proc / str(pid)
        d.mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
        (d / "exe").symlink_to(exe)
        (d / "maps").write_text(maps)
    script = mcp_ssh.PROCESS_EXECUTABLE_FILES_PROC_SCRIPT.replace("/proc/", f"{proc}/")
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True)


def test_process_executable_files_marks_files_replaced_since_they_were_loaded(tmp_path):
    result = _run_proc_script(tmp_path, {
        42: ("nginx", "/usr/sbin/nginx (deleted)", UPGRADED_MAPS),
        43: ("sshd", "/usr/sbin/sshd", CURRENT_MAPS),
    })
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "P\t42\tnginx\t/usr/sbin/nginx\tdeleted",
        "F\t/usr/sbin/nginx\tdeleted",
        "F\t/usr/lib/x86_64-linux-gnu/libc.so.6",
        "F\t/usr/lib/x86_64-linux-gnu/libssl.so.3\tdeleted",
        "F\t/memfd:doublemapper\tdeleted",
        # not the log (mapped, but not as code) nor zoneinfo; [vdso] is not a file
        "P\t43\tsshd\t/usr/sbin/sshd",
        "F\t/usr/sbin/sshd",
        "F\t/usr/lib/x86_64-linux-gnu/libc.so.6",
    ]


def test_process_executable_files_package_lookup_gets_the_clean_paths(tmp_path):
    procs = _run_proc_script(tmp_path, {42: ("nginx", "/usr/sbin/nginx (deleted)", UPGRADED_MAPS)}).stdout
    paths = subprocess.run(["sh", "-c", mcp_ssh.PROCESS_EXECUTABLE_FILES_PATHS], input=procs,
                           capture_output=True, text=True).stdout.splitlines()
    assert "/usr/sbin/nginx" in paths and "/usr/lib/x86_64-linux-gnu/libssl.so.3" in paths
    assert not [p for p in paths if "deleted" in p]

# ============================================================
# get_listening_sockets — ss, with a netstat fallback
# ============================================================

def _run_listening_sockets_cmd(tmp_path, programs, uid="0"):
    """Runs the command with only the given fake programs (name -> script body) on PATH."""
    programs = {"id": f"echo {uid}", **programs}
    for name, body in programs.items():
        f = tmp_path / name
        f.write_text("#!/bin/sh\n" + body + "\n")
        f.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", "-c", mcp_ssh.LISTENING_SOCKETS_CMD], capture_output=True, text=True,
        env={"PATH": str(tmp_path)},
    )


SUDO_ALLOWED = 'shift; echo "via sudo: $*"'
SUDO_REFUSED = "echo 'sudo: a password is required' >&2; exit 1"
PLAIN_NOTE = mcp_ssh.LISTENING_SOCKETS_PLAIN_NOTE + "\n"


def test_listening_sockets_root_uses_ss_directly(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {
        "ss": 'echo "ss $*"', "netstat": 'echo "netstat $*"', "sudo": SUDO_ALLOWED,
    })
    assert result.returncode == 0
    assert result.stdout == "ss -tulpn\n"


def test_listening_sockets_root_falls_back_to_netstat(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {"netstat": 'echo "netstat $*"'})
    assert result.returncode == 0
    assert result.stdout == "# ss is not installed: netstat -tulnp\nnetstat -tulnp\n"


def test_listening_sockets_non_root_goes_through_sudo(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {
        "ss": 'echo "ss $*"', "sudo": SUDO_ALLOWED,
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == "via sudo: ss -tulpn\n"


def test_listening_sockets_non_root_netstat_goes_through_doas(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {
        "netstat": 'echo "netstat $*"', "doas": 'shift; echo "via doas: $*"',
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == "# ss is not installed: netstat -tulnp\nvia doas: netstat -tulnp\n"


def test_listening_sockets_sudo_refused_runs_plain_with_note(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {
        "ss": 'echo "ss $*"', "sudo": SUDO_REFUSED,
    }, uid="1000")
    assert result.returncode == 0
    assert result.stdout == PLAIN_NOTE + "ss -tulpn\n"
    assert "password is required" not in result.stderr


def test_listening_sockets_no_sudo_or_doas_runs_plain_with_note(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {"ss": 'echo "ss $*"'}, uid="1000")
    assert result.returncode == 0
    assert result.stdout == PLAIN_NOTE + "ss -tulpn\n"


def test_listening_sockets_ss_failure_is_not_hidden_by_fallback(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {
        "ss": "echo 'ss: boom' >&2; exit 3",
        "netstat": 'echo "netstat $*"',
    })
    assert result.returncode == 3
    assert result.stdout == ""
    assert "ss: boom" in result.stderr


def test_listening_sockets_neither_installed(tmp_path):
    result = _run_listening_sockets_cmd(tmp_path, {})
    assert result.returncode == 127
    assert result.stdout == ""
    assert "neither ss nor netstat is installed on this host" in result.stderr

# ============================================================
# get_sshd_effective_config — sshd -T with /usr/sbin fallback
# ============================================================

def test_sshd_effective_config_command_building(mock_run_ssh_command):
    mcp_ssh.get_sshd_effective_config(host="h", user="u")
    mock_run_ssh_command.assert_called_once()
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == (
        "SSHD=$(command -v sshd || echo /usr/sbin/sshd); " + mcp_ssh.AS_ROOT_PREFIX + '$AS_ROOT "$SSHD" -T'
    )


# ============================================================
# get_ps_aux_top_* — BusyBox fallback, run in local bash with a fake ps/top
# ============================================================

BUSYBOX_PS = """#!/bin/sh
case "$*" in
  *--sort*) echo "ps: unrecognized option: sort" >&2; exit 1 ;;
esac
cat <<'OUT'
PID   USER     RSS  VSZ  COMMAND
    1 root      900 1636 /sbin/init
   10 app      1.5g 2.1g java -jar big.jar
   11 app       12m  40m nginx: worker
   12 app      5312 7300 sshd-session: alpine [priv]
    2 root        0    0 [kthreadd]
OUT
"""

BUSYBOX_TOP = """#!/bin/sh
cat <<'OUT'
Mem: 142504K used, 337108K free, 3244K shrd, 9056K buff, 53856K cached
CPU:   0% usr   0% sys   0% nic 100% idle   0% io   0% irq   0% sirq
Load average: 0.00 0.00 0.00 2/88 3284
  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND
 2649  2647 alpine   S     7608   2%   0   3% sshd-session: alpine@pts/0
    1     0 root     S     1636   0%   0   0% /sbin/init
OUT
"""

PROCPS_PS = """#!/bin/sh
echo "USER PID %CPU %MEM COMMAND"
# long enough to overflow a pipe buffer: cutting the rows must not end in SIGPIPE
i=0; while [ $i -lt 3000 ]; do echo "root $i 0.0 0.0 proc$i --a-rather-long-argument-list-to-fill-the-pipe"; i=$((i+1)); done
"""


def run_with_fake_bin(tmp_path, cmd, scripts):
    """Runs cmd in local bash with the given fake programs placed first on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in scripts.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    return subprocess.run(
        ["bash", "-c", cmd], capture_output=True, text=True,
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
    )


def test_ps_top_cpu_falls_back_to_busybox_top(tmp_path):
    res = run_with_fake_bin(tmp_path, mcp_ssh.PS_TOP_CPU_CMD, {"ps": BUSYBOX_PS, "top": BUSYBOX_TOP})
    assert res.returncode == 0
    assert res.stdout.splitlines() == [
        "# BusyBox: top -b -n 1, sorted by CPU usage at this moment",
        "  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND",
        " 2649  2647 alpine   S     7608   2%   0   3% sshd-session: alpine@pts/0",
        "    1     0 root     S     1636   0%   0   0% /sbin/init",
    ]


def test_ps_top_mem_falls_back_to_busybox_ps_sorted_by_rss(tmp_path):
    res = run_with_fake_bin(tmp_path, mcp_ssh.PS_TOP_MEM_CMD, {"ps": BUSYBOX_PS})
    assert res.returncode == 0
    assert res.stdout.splitlines() == [
        "# BusyBox: ps -o pid,user,rss,vsz,args, sorted by RSS",
        "PID   USER     RSS  VSZ  COMMAND",
        "   10 app      1.5g 2.1g java -jar big.jar",
        "   11 app       12m  40m nginx: worker",
        "   12 app      5312 7300 sshd-session: alpine [priv]",
        "    1 root      900 1636 /sbin/init",
        "    2 root        0    0 [kthreadd]",
    ]


@pytest.mark.parametrize("cmd", [mcp_ssh.PS_TOP_CPU_CMD, mcp_ssh.PS_TOP_MEM_CMD])
def test_ps_top_uses_procps_when_it_works(tmp_path, cmd):
    res = run_with_fake_bin(tmp_path, cmd, {"ps": PROCPS_PS})
    assert res.returncode == 0
    lines = res.stdout.splitlines()
    assert lines[0] == "USER PID %CPU %MEM COMMAND"
    assert len(lines) == 10


def test_ps_top_cpu_reports_failure_when_fallback_also_fails(tmp_path):
    failing_top = "#!/bin/sh\necho 'top: broken' >&2\nexit 1\n"
    res = run_with_fake_bin(tmp_path, mcp_ssh.PS_TOP_CPU_CMD, {"ps": BUSYBOX_PS, "top": failing_top})
    assert res.returncode != 0
    assert "top: broken" in res.stderr


# ============================================================
# docker_cmd — direct when the daemon is reachable, else sudo -n / doas -n
# ============================================================

def test_docker_prefix_text():
    assert mcp_ssh.DOCKER_PREFIX == (
        "if ! command -v docker >/dev/null 2>&1; then "
        "echo 'docker is not installed on this host' >&2; exit 127; fi; "
        "DOCKER=docker; if ! docker version >/dev/null 2>&1; then "
        'AS_ROOT=; if [ "$(id -u)" != 0 ]; then '
        "if command -v sudo >/dev/null 2>&1; then AS_ROOT='sudo -n'; "
        "elif command -v doas >/dev/null 2>&1; then AS_ROOT='doas -n'; fi; fi; "
        'DOCKER="$AS_ROOT docker"; fi; '
    )


# a docker whose daemon refuses this user, unless FAKE_ROOT is set (by the fake sudo/doas)
FAKE_DOCKER = """#!/bin/sh
if [ "$DOCKER_GROUP" = 1 ] || [ "$FAKE_ROOT" = 1 ]; then echo "docker $* (root=${FAKE_ROOT:-0})"; exit 0; fi
echo "permission denied while trying to connect to the docker API" >&2; exit 1
"""
FAKE_ESCALATE = '#!/bin/sh\n[ "$1" = -n ] && shift\nFAKE_ROOT=1 exec "$@"\n'
FAKE_ID = "#!/bin/sh\necho 1000\n"


def run_docker_cmd(tmp_path, scripts, docker_group="0"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in scripts.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    # the fake bin dir is the whole PATH, so the real sudo/docker are never found
    return subprocess.run(
        [shutil.which("bash"), "-c", mcp_ssh.docker_cmd("ps --all")], capture_output=True, text=True,
        env={"PATH": str(bin_dir), "DOCKER_GROUP": docker_group},
    )


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("helpers, docker_group, expected", [
    (["sudo", "doas"], "1", "docker ps --all (root=0)"),   # daemon reachable: no escalation
    (["sudo", "doas"], "0", "docker ps --all (root=1)"),   # sudo -n
    (["doas"], "0", "docker ps --all (root=1)"),           # doas -n (Alpine)
])
def test_docker_cmd_in_bash(tmp_path, helpers, docker_group, expected):
    scripts = {"docker": FAKE_DOCKER, "id": FAKE_ID, **{h: FAKE_ESCALATE for h in helpers}}
    res = run_docker_cmd(tmp_path, scripts, docker_group)
    assert (res.returncode, res.stdout.strip(), res.stderr) == (0, expected, "")


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_docker_cmd_without_access_or_escalation_shows_docker_error(tmp_path):
    res = run_docker_cmd(tmp_path, {"docker": FAKE_DOCKER, "id": FAKE_ID})
    assert res.returncode == 1
    assert "permission denied while trying to connect to the docker API" in res.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_docker_cmd_reports_missing_docker(tmp_path):
    res = run_docker_cmd(tmp_path, {"id": FAKE_ID})
    assert (res.returncode, res.stdout, res.stderr) == (127, "", "docker is not installed on this host\n")


# ============================================================
# busybox_fallback — run in local bash with a fake program
# ============================================================

FAKE_BUSYBOX_TOOL = """#!/bin/sh
case "$1" in
  --help) echo "BusyBox v1.37.0 multi-call binary." >&2; exit 1 ;;
  "") i=0; echo "HEADER"; while [ $i -lt 5 ]; do echo "row$i"; i=$((i+1)); done ;;
  *) echo "tool: unrecognized option" >&2; exit 1 ;;
esac
"""

FAKE_FULL_TOOL = """#!/bin/sh
case "$1" in
  --help) echo "Usage: tool [options]" ;;
  --bad) echo "tool: real failure" >&2; exit 3 ;;
  *) echo "full output $*" ;;
esac
"""


def test_busybox_fallback_runs_fallback_on_busybox(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool -x", "tool", "echo '# BusyBox'; tool | awk 'NR <= 3'")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_BUSYBOX_TOOL})
    assert res.returncode == 0
    assert res.stdout.splitlines() == ["# BusyBox", "HEADER", "row0", "row1"]
    assert res.stderr == ""


def test_busybox_fallback_keeps_normal_output(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool -x", "tool", "echo fallback")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_FULL_TOOL})
    assert (res.returncode, res.stdout, res.stderr) == (0, "full output -x\n", "")


def test_busybox_fallback_passes_real_failure_through(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool --bad", "tool", "echo fallback")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_FULL_TOOL})
    assert (res.returncode, res.stdout, res.stderr) == (3, "", "tool: real failure\n")


def test_busybox_fallback_applies_output_filter_to_normal_output(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool -x", "tool", "echo fallback", output_filter="tr a-z A-Z")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_FULL_TOOL})
    assert (res.returncode, res.stdout, res.stderr) == (0, "FULL OUTPUT -X\n", "")


def test_busybox_fallback_output_filter_does_not_mask_failure(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool --bad", "tool", "echo fallback", output_filter="head -n 1")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_FULL_TOOL})
    assert (res.returncode, res.stdout, res.stderr) == (3, "", "tool: real failure\n")


def test_busybox_fallback_output_filter_is_not_applied_to_fallback(tmp_path):
    cmd = mcp_ssh.busybox_fallback("tool -x", "tool", "echo '# BusyBox'; tool", output_filter="head -n 1")
    res = run_with_fake_bin(tmp_path, cmd, {"tool": FAKE_BUSYBOX_TOOL})
    assert res.returncode == 0
    assert res.stdout.splitlines() == ["# BusyBox", "HEADER", "row0", "row1", "row2", "row3", "row4"]


# ============================================================
# get_top — second sample of procps top, run in local bash with a fake top
# ============================================================

# two samples; the second one is long enough to be cut by head
PROCPS_TOP = """#!/bin/sh
case "$*" in
  "-b -n 2 -d 1 -c -w 512") ;;
  *) echo "top: unexpected arguments: $*" >&2; exit 1 ;;
esac
for sample in 1 2; do
  echo "top - 10:00:0$sample up 1 day,  1 user,  load average: 0.00, 0.00, 0.00"
  echo "%Cpu(s): sample $sample"
  echo ""
  echo "    PID USER      %CPU COMMAND"
  i=0; while [ $i -lt 3000 ]; do echo "  $i root 0.0 sample$sample proc$i"; i=$((i+1)); done
  echo ""
done
"""


def get_top_cmd(mock_run_ssh_command):
    mcp_ssh.get_top(host="h", user="u")
    return mock_run_ssh_command.call_args[0][2]


def test_get_top_returns_second_sample_cut_to_30_lines(tmp_path, mock_run_ssh_command):
    res = run_with_fake_bin(tmp_path, get_top_cmd(mock_run_ssh_command), {"top": PROCPS_TOP})
    assert res.returncode == 0
    lines = res.stdout.splitlines()
    assert len(lines) == 30
    assert lines[0].startswith("top - 10:00:02")
    assert lines[1] == "%Cpu(s): sample 2"
    assert lines[4] == "  0 root 0.0 sample2 proc0"
    assert not any("sample1" in line or "sample 1" in line for line in lines)


def test_get_top_falls_back_to_busybox_top(tmp_path, mock_run_ssh_command):
    busybox_top = """#!/bin/sh
case "$*" in
  --help) echo "BusyBox v1.37.0 multi-call binary." >&2; exit 1 ;;
  "-b -n 1")
    echo "Mem: 142504K used"; echo "  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND"
    echo "  9 1 root S 1636 0% 0 0% $(printf '%0300d' 0)"
    i=0; while [ $i -lt 3000 ]; do echo "  $i 1 root S 1636 0% 0 0% proc$i"; i=$((i+1)); done ;;
  *) echo "top: unrecognized option: c" >&2; exit 1 ;;
esac
"""
    res = run_with_fake_bin(tmp_path, get_top_cmd(mock_run_ssh_command), {"top": busybox_top})
    assert res.returncode == 0
    lines = res.stdout.splitlines()
    assert len(lines) == 30
    assert lines[:4] == [
        "# BusyBox: top -b -n 1",
        "Mem: 142504K used",
        "  PID  PPID USER     STAT   VSZ %VSZ CPU %CPU COMMAND",
        "  9 1 root S 1636 0% 0 0% " + "0" * 300,
    ]
    assert lines[4] == "  0 1 root S 1636 0% 0 0% proc0"


def test_get_top_reports_failure_when_busybox_top_also_fails(tmp_path, mock_run_ssh_command):
    failing_top = """#!/bin/sh
case "$*" in
  --help) echo "BusyBox v1.37.0 multi-call binary." >&2; exit 1 ;;
  *) echo "top: broken" >&2; exit 4 ;;
esac
"""
    res = run_with_fake_bin(tmp_path, get_top_cmd(mock_run_ssh_command), {"top": failing_top})
    assert (res.returncode, res.stdout, res.stderr) == (4, "", "top: broken\n")


# ============================================================
# as_root — sudo -n / doas -n for the few tools that need root
# ============================================================

def test_last_logins_does_not_escalate(mock_run_ssh_command):
    mcp_ssh.get_last_logins(host="h", user="u")
    assert "AS_ROOT" not in mock_run_ssh_command.call_args[0][2]


def run_as_root_in_bash(tmp_path, uid, helpers):
    """Runs as_root('echo hi there') in local bash with a fake id and fake sudo/doas on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    scripts = {"id": f"#!/bin/sh\necho {uid}\n"}
    for helper in helpers:
        scripts[helper] = f'#!/bin/sh\necho "{helper} $*"\n'
    for name, body in scripts.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    bash = shutil.which("bash")
    # only the fake bin dir is on PATH, so the real sudo is never found; echo is a builtin
    return subprocess.run(
        [bash, "-c", mcp_ssh.as_root("echo hi there")],
        capture_output=True, text=True, check=True, env={"PATH": str(bin_dir)},
    ).stdout.strip()


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("uid, helpers, expected", [
    (0, ["sudo", "doas"], "hi there"),            # already root: no escalation
    (1000, ["sudo", "doas"], "sudo -n echo hi there"),
    (1000, ["doas"], "doas -n echo hi there"),    # Alpine
    (1000, [], "hi there"),                       # neither: runs as the login user
])
def test_as_root_in_bash(tmp_path, uid, helpers, expected):
    assert run_as_root_in_bash(tmp_path, uid, helpers) == expected


# ============================================================
# get_php_info — CLI / CGI / FPM detection
# ============================================================

def test_php_info_command_building(mock_run_ssh_command):
    mcp_ssh.get_php_info(host="h", user="u")
    mock_run_ssh_command.assert_called_once()
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "php -v" in cmd
    assert "PHP_SAPI" in cmd
    assert "/usr/bin/php-cgi*" in cmd
    assert "/usr/sbin/php-fpm*" in cmd
    assert "pgrep -a" in cmd


def test_php_info_checks_mod_php(mock_run_ssh_command):
    mcp_ssh.get_php_info(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "command -v apache2 || command -v httpd" in cmd
    assert "/etc/apache2/mods-enabled/*.load" in cmd
    assert "/etc/httpd/conf.modules.d/*.conf" in cmd
    assert "apachectl -M" in cmd


# ============================================================
# get_lockfiles — command building
# ============================================================

def test_lockfiles_command_building(mock_run_ssh_command):
    mcp_ssh.get_lockfiles(host="h", user="u", abs_paths=["/var/www/app", "/srv/my app"])
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith("find /var/www/app '/srv/my app' -maxdepth 4 ")
    assert (
        r"\( -name node_modules -o -name vendor -o -name .git -o -name venv -o -name .venv \) -prune -o "
        r"-type f \( -name composer.lock -o -name package-lock.json -o -name yarn.lock -o -name pnpm-lock.yaml "
        r"-o -name 'requirements*.txt' -o -name poetry.lock -o -name uv.lock -o -name Pipfile.lock "
        r"-o -name Gemfile.lock -o -name go.sum -o -name Cargo.lock \)"
    ) in cmd
    assert "-exec ls -l {} +" in cmd
    assert "head -c" not in cmd
    assert mock_run_ssh_command.call_args[1].get("success_exit_codes") == (0, 1)


def test_lockfiles_include_contents(mock_run_ssh_command):
    mcp_ssh.get_lockfiles(host="h", user="u", abs_paths=["/app"], include_contents=True, max_depth=2)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "-maxdepth 2 " in cmd
    assert "head -n 20" in cmd
    # whole file or a 'skipped' line, never a cut-off file
    assert "head -c" not in cmd
    assert 'cat "$f"' in cmd
    assert '[ "$size" -gt 5000000 ]' in cmd
    assert "[ $((total + size)) -gt 10000000 ]" in cmd


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_lockfiles_contents_are_whole_or_skipped_in_bash(mock_run_ssh_command, tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_ssh, "LOCKFILE_MAX_BYTES_PER_FILE", 100)
    monkeypatch.setattr(mcp_ssh, "LOCKFILE_MAX_BYTES_TOTAL", 150)
    for name, size in (("a/go.sum", 80), ("b/Cargo.lock", 80), ("c/uv.lock", 101), ("d/yarn.lock", 60)):
        (tmp_path / name).parent.mkdir()
        (tmp_path / name).write_text(name[0] * size)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "yarn.lock").write_text("pruned")
    (tmp_path / "notes.txt").write_text("not a lockfile")

    mcp_ssh.get_lockfiles(host="h", user="u", abs_paths=[str(tmp_path)], include_contents=True)
    cmd = mock_run_ssh_command.call_args[0][2]
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=True).stdout

    blocks = {}
    for block in out.split("===== ")[1:]:
        header, _, body = block.partition(" =====\n")
        blocks[header.split(" ", 1)[0].rsplit("/", 1)[1]] = (header.split(" ", 1)[1], body.strip())
    assert set(blocks) == {"go.sum", "Cargo.lock", "uv.lock", "yarn.lock"}
    assert blocks["uv.lock"] == ("(skipped: 101 bytes, over the 100 byte per-file limit)", "")
    # every other file is either complete or skipped with its size, never partial
    sizes = {"go.sum": ("a", 80), "Cargo.lock": ("b", 80), "yarn.lock": ("d", 60)}
    whole = 0
    for name, (char, size) in sizes.items():
        note, body = blocks[name]
        if note == f"({size} bytes)":
            assert body == char * size
            whole += size
        else:
            assert note == f"(skipped: {size} bytes, would exceed the 150 byte total limit)"
            assert body == ""
    assert 0 < whole <= 150


# ============================================================
# get_docker_logs / get_docker_stats / get_docker_inspect — command building
# ============================================================

def test_docker_logs_default_command(mock_run_ssh_command):
    mcp_ssh.get_docker_logs(container="web", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == mcp_ssh.DOCKER_PREFIX + "$DOCKER logs --tail 200 web 2>&1"


def test_docker_logs_by_id_with_lines_and_since(mock_run_ssh_command):
    mcp_ssh.get_docker_logs(container="0123456789ab", host="h", user="u", lines=50, since="30 min ago")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == mcp_ssh.DOCKER_PREFIX + "$DOCKER logs --tail 50 --since 30m 0123456789ab 2>&1"


def test_docker_logs_absolute_since_is_rfc3339(mock_run_ssh_command):
    mcp_ssh.get_docker_logs(container="web", host="h", user="u", since="2026-11-10 14:00")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "--since 2026-11-10T14:00:00 " in cmd


def test_docker_stats_command(mock_run_ssh_command):
    mcp_ssh.get_docker_stats(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == mcp_ssh.DOCKER_PREFIX + "$DOCKER stats --no-stream"


def test_docker_inspect_command(mock_run_ssh_command):
    mcp_ssh.get_docker_inspect(container="web_1", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith(mcp_ssh.DOCKER_PREFIX + "$DOCKER inspect --type container --format '")
    assert cmd.endswith("' web_1")
    assert "{{json .State}}" in cmd


def test_docker_inspect_never_exposes_env(mock_run_ssh_command):
    mcp_ssh.get_docker_inspect(container="web", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "Env" not in cmd
    assert "{{json .Config}}" not in cmd
    assert "{{json .}}" not in cmd


# ============================================================
# kubectl tools — command building
# ============================================================

def test_kubectl_logs_default_command(mock_run_ssh_command):
    mcp_ssh.get_kubectl_logs(pod="web-7d4b9c-x2x", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "kubectl logs --tail=200 --namespace=default web-7d4b9c-x2x"


def test_kubectl_logs_all_options(mock_run_ssh_command):
    mcp_ssh.get_kubectl_logs(
        pod="web-0", host="h", user="u", namespace="prod", container="app",
        previous=True, lines=50, since="30 min ago",
    )
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "kubectl logs --tail=50 --namespace=prod --container=app --previous --since=30m web-0"


def test_kubectl_logs_absolute_since_uses_since_time(mock_run_ssh_command):
    mcp_ssh.get_kubectl_logs(pod="web-0", host="h", user="u", since="2026-11-10T14:00:00Z")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "--since-time=2026-11-10T14:00:00Z" in cmd
    assert "--since=" not in cmd


def test_kubectl_describe_command(mock_run_ssh_command):
    mcp_ssh.get_kubectl_describe(resource_type="pod", name="web-0", host="h", user="u", namespace="prod")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "kubectl describe pod web-0 --namespace=prod"


@pytest.mark.parametrize("resource_type, expected", [
    ("po", "pod"), ("Pods", "pod"), ("deploy", "deployment"), ("svc", "service"),
    ("ingresses", "ingress"), ("node", "node"), ("pvc", "persistentvolumeclaim"), (" hpa ", "horizontalpodautoscaler"),
])
def test_kubectl_describe_resource_type_aliases(resource_type, expected, mock_run_ssh_command):
    mcp_ssh.get_kubectl_describe(resource_type=resource_type, name="x1", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == f"kubectl describe {expected} x1 --namespace=default"


def test_kubectl_events_default_all_namespaces(mock_run_ssh_command):
    mcp_ssh.get_kubectl_events(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == (
        "set -o pipefail; kubectl get events --sort-by=.lastTimestamp --all-namespaces" + tail_with_header(200)
    )


def test_kubectl_events_namespace_and_warnings(mock_run_ssh_command):
    mcp_ssh.get_kubectl_events(host="h", user="u", namespace="prod", warnings_only=True, lines=20)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == (
        "set -o pipefail; kubectl get events --sort-by=.lastTimestamp --namespace=prod "
        "--field-selector=type=Warning" + tail_with_header(20)
    )


# ============================================================
# crictl tools — command building
# ============================================================

@pytest.mark.parametrize("tool_func, expected_cmd", [
    (mcp_ssh.get_crictl_ps, "crictl ps --all"),
    (mcp_ssh.get_crictl_images, "crictl images"),
    (mcp_ssh.get_crictl_imagefsinfo, "crictl imagefsinfo"),
])
def test_crictl_simple_tools(tool_func, expected_cmd, mock_run_ssh_command):
    tool_func(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == expected_cmd


def test_crictl_logs_default_command(mock_run_ssh_command):
    mcp_ssh.get_crictl_logs(container_id="0123456789abc", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "crictl logs --tail=200 0123456789abc 2>&1"


def test_crictl_logs_with_lines_and_since(mock_run_ssh_command):
    mcp_ssh.get_crictl_logs(container_id="0123456789abc", host="h", user="u", lines=10, since="2 hours ago")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "crictl logs --tail=10 --since=2h 0123456789abc 2>&1"


def _ssh_result(stdout, exit_code=0, stderr=""):
    return {
        "ok": exit_code == 0,
        "host": "testhost",
        "collected_at_utc": "2025-01-01T00:00:00+00:00",
        "data": {"command": "test", "exit_code": exit_code, "stdout": stdout, "stderr": stderr},
    }


CRICTL_INSPECT_JSON = """{
  "status": {"id": "0123456789abc", "state": "CONTAINER_RUNNING", "exitCode": 0},
  "info": {
    "config": {"envs": [{"key": "DB_PASSWORD", "value": "hunter2"}]},
    "runtimeSpec": {"process": {"env": ["PATH=/usr/bin", "API_TOKEN=s3cr3t=="], "args": ["app"]}}
  }
}"""


def test_crictl_inspect_command_and_redaction(mock_run_ssh_command):
    mock_run_ssh_command.return_value = _ssh_result(CRICTL_INSPECT_JSON)
    result = mcp_ssh.get_crictl_inspect(container_id="0123456789abc", host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == "crictl inspect --output json 0123456789abc"
    assert result["ok"] is True
    stdout = result["data"]["stdout"]
    assert "hunter2" not in stdout and "s3cr3t" not in stdout and "/usr/bin" not in stdout
    parsed = mcp_ssh.json.loads(stdout)
    assert parsed["status"]["state"] == "CONTAINER_RUNNING"
    assert parsed["info"]["config"]["envs"] == [{"key": "DB_PASSWORD", "value": "<redacted>"}]
    assert parsed["info"]["runtimeSpec"]["process"]["env"] == ["PATH=<redacted>", "API_TOKEN=<redacted>"]
    assert parsed["info"]["runtimeSpec"]["process"]["args"] == ["app"]


def test_crictl_inspect_image_command_and_redaction(mock_run_ssh_command):
    mock_run_ssh_command.return_value = _ssh_result(
        '{"status": {"repoTags": ["nginx:1.27"]}, "info": {"imageSpec": {"config": {"Env": ["NPM_TOKEN=abc"]}}}}'
    )
    result = mcp_ssh.get_crictl_inspect_image(image="registry.k8s.io/pause:3.9", host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == "crictl inspecti --output json registry.k8s.io/pause:3.9"
    parsed = mcp_ssh.json.loads(result["data"]["stdout"])
    assert parsed["status"]["repoTags"] == ["nginx:1.27"]
    assert parsed["info"]["imageSpec"]["config"]["Env"] == ["NPM_TOKEN=<redacted>"]


@pytest.mark.parametrize("tool_func, kwargs", [
    (mcp_ssh.get_crictl_inspect, {"container_id": "0123456789abc"}),
    (mcp_ssh.get_crictl_inspect_image, {"image": "nginx"}),
])
def test_crictl_inspect_unparseable_output_is_dropped(tool_func, kwargs, mock_run_ssh_command):
    mock_run_ssh_command.return_value = _ssh_result("env: SECRET=hunter2 (not json)")
    result = tool_func(host="h", user="u", **kwargs)
    assert result["ok"] is False
    assert result["data"]["stdout"] == ""
    assert "hunter2" not in str(result)


def test_crictl_inspect_failure_passes_stderr_through(mock_run_ssh_command):
    mock_run_ssh_command.return_value = _ssh_result("", exit_code=1, stderr="container not found")
    result = mcp_ssh.get_crictl_inspect(container_id="0123456789abc", host="h", user="u")
    assert result["ok"] is False
    assert result["data"]["stderr"] == "container not found"


def test_crictl_inspect_connection_error_passes_through(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {"ok": False, "error": "Network error"}
    result = mcp_ssh.get_crictl_inspect(container_id="0123456789abc", host="h", user="u")
    assert result == {"ok": False, "error": "Network error"}


# ============================================================
# get_ip_addr / get_ip_route — command building
# ============================================================

def test_ip_addr_command(mock_run_ssh_command):
    mcp_ssh.get_ip_addr(host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == "ip addr show"


def test_ip_route_covers_ipv4_and_ipv6(mock_run_ssh_command):
    mcp_ssh.get_ip_route(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == "echo '== IPv4 =='; ip route show; echo '== IPv6 =='; ip -6 route show"


def test_ip_neigh_sends_its_command(mock_run_ssh_command):
    mcp_ssh.get_ip_neigh(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == mcp_ssh.ip_neigh_cmd(False)
    assert "ip -4 neigh show" in cmd and "ip -6 neigh show" in cmd and "ip -s" not in cmd


def test_ip_neigh_details_adds_stats(mock_run_ssh_command):
    mcp_ssh.get_ip_neigh(host="h", user="u", details=True)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert "ip -s -4 neigh show" in cmd and "ip -s -6 neigh show" in cmd


@pytest.mark.parametrize("details", ["true", 1, None])
def test_ip_neigh_rejects_non_boolean_details(mock_run_ssh_command, details):
    result = mcp_ssh.get_ip_neigh(host="h", user="u", details=details)
    assert result == {"ok": False, "error": "Invalid value of details, should be Boolean"}
    mock_run_ssh_command.assert_not_called()


def _run_ip_neigh(tmp_path, ip_script=None, details=False):
    """Runs ip_neigh_cmd(details) locally with a fake `ip` (or none) first on PATH, and a fake
    /proc/net/arp; returns (exit code, stdout)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("sh", "printf"):
        path = shutil.which(tool)
        if path:
            os.symlink(path, bin_dir / tool)
    if ip_script is not None:
        ip = bin_dir / "ip"
        ip.write_text("#!/bin/sh\n" + ip_script)
        ip.chmod(0o755)
    arp = tmp_path / "arp"
    arp.write_text("IP address       HW type     Flags       HW address            Mask     Device\n"
                   "10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n")
    cat = bin_dir / "cat"
    cat.write_text(f'#!/bin/sh\n[ "$1" = /proc/net/arp ] && exec {shutil.which("cat")} {arp}\n'
                   f'exec {shutil.which("cat")} "$@"\n')
    cat.chmod(0o755)
    proc = subprocess.run([str(bin_dir / "sh"), "-c", mcp_ssh.ip_neigh_cmd(details)],
                          env={"PATH": str(bin_dir)}, capture_output=True, text=True)
    return proc.returncode, proc.stdout


def test_ip_neigh_prints_both_families(tmp_path):
    rc, out = _run_ip_neigh(tmp_path, (
        'case "$1" in -4) echo "10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE" ;; '
        '-6) echo "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:01 router STALE" ;; esac\n'))
    assert rc == 0
    assert out == ("== IPv4 ==\n10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
                   "== IPv6 ==\nfe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:01 router STALE\n")


def test_ip_neigh_says_when_a_table_is_empty(tmp_path):
    rc, out = _run_ip_neigh(tmp_path, "exit 0\n")
    assert rc == 0
    assert out == "== IPv4 ==\n(no IPv4 neighbors)\n== IPv6 ==\n(no IPv6 neighbors)\n"


@pytest.mark.parametrize("details", [False, True])
@pytest.mark.parametrize("ip_script", [None, "echo 'ip: unknown command neigh' >&2; exit 1\n"])
def test_ip_neigh_falls_back_to_proc_net_arp(tmp_path, ip_script, details):
    rc, out = _run_ip_neigh(tmp_path, ip_script, details)
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == mcp_ssh.IP_NEIGH_NO_IP_HEADER
    assert lines[1].startswith("IP address")
    assert lines[2].startswith("10.0.0.1 ")


# ============================================================
# get_dns_lookup — command building
# ============================================================

RESOLV_CONF_PREFIX = "echo '== /etc/resolv.conf =='; cat /etc/resolv.conf; echo; "


def test_dns_lookup_default_uses_getent_ahosts(mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name="example.com", host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == RESOLV_CONF_PREFIX + (
        "echo '== getent ahosts example.com =='; getent ahosts example.com; rc=$?; "
        '[ "$rc" -eq 0 ] || echo "not resolved (getent exit code $rc)"; exit "$rc"'
    )


@pytest.mark.parametrize("address", ["192.0.2.10", "2001:db8::1"])
def test_dns_lookup_ip_uses_getent_hosts(address, mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name=address, host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert f"; getent hosts {address}; rc=$?" in cmd
    assert "ahosts" not in cmd


def test_dns_lookup_dig_checks_availability_first(mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name="example.com", host="h", user="u", use_dig=True)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == RESOLV_CONF_PREFIX + (
        "echo '== dig +time=2 +tries=2 example.com A =='; "
        "if ! command -v dig >/dev/null 2>&1; then "
        "echo 'dig is not installed on this host, call again with use_dig=False' >&2; exit 127; fi; "
        "dig +time=2 +tries=2 example.com A"
    )
    assert "getent" not in cmd
    assert "+short" not in cmd


def test_dns_lookup_dig_reverse_for_ip(mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name="192.0.2.10", host="h", user="u", use_dig=True)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.endswith("fi; dig +time=2 +tries=2 -x 192.0.2.10")


@pytest.mark.parametrize("record_type, expected", [("MX", "MX"), ("txt", "TXT"), (" aaaa ", "AAAA"), ("A", "A")])
def test_dns_lookup_dig_record_type(record_type, expected, mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name="example.com", host="h", user="u", use_dig=True, record_type=record_type)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.endswith(f"fi; dig +time=2 +tries=2 example.com {expected}")


@pytest.mark.parametrize("server", ["8.8.8.8", "2001:4860:4860::8888", "ns1.example.com"])
def test_dns_lookup_dig_server(server, mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(name="example.com", host="h", user="u", use_dig=True, record_type="NS", server=server)
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.endswith(f"fi; dig +time=2 +tries=2 @{server} example.com NS")
    assert f"echo '== dig +time=2 +tries=2 @{server} example.com NS =='" in cmd


@pytest.mark.parametrize("record_type", ["A", "PTR", "ptr"])
def test_dns_lookup_dig_reverse_with_server(record_type, mock_run_ssh_command):
    mcp_ssh.get_dns_lookup(
        name="192.0.2.10", host="h", user="u", use_dig=True, record_type=record_type, server="8.8.8.8"
    )
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.endswith("fi; dig +time=2 +tries=2 @8.8.8.8 -x 192.0.2.10")


# ============================================================
# check_tcp_connect — command building
# ============================================================

NC_CHECK_PREFIX = (
    "if ! command -v nc >/dev/null 2>&1; then "
    "echo 'nc is not installed on this host' >&2; exit 127; fi; "
)


@pytest.mark.parametrize("target_host", ["db.internal", "192.0.2.10", "2001:db8::1", "::1"])
def test_tcp_connect_command(target_host, mock_run_ssh_command):
    mcp_ssh.check_tcp_connect(target_host=target_host, target_port=5432, host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == NC_CHECK_PREFIX + f"nc -vz -w 3 {target_host} 5432"


def test_tcp_connect_target_is_not_the_ssh_connection(mock_run_ssh_command):
    mcp_ssh.check_tcp_connect(target_host="db.internal", target_port=5432, host="h", user="u", port=2222)
    args = mock_run_ssh_command.call_args[0]
    assert args[0] == "h"
    assert args[3] == 2222
    assert args[2].endswith("nc -vz -w 3 db.internal 5432")


# ============================================================
# check_http — validation, URL and command
# ============================================================

@pytest.mark.parametrize("kwargs, url", [
    ({"target_host": "example.com"}, "https://example.com/"),
    ({"target_host": "app.internal", "scheme": "http", "target_port": 8080, "path": "/healthz"},
     "http://app.internal:8080/healthz"),
    ({"target_host": "2001:db8::1", "target_port": 8443, "path": "/api/v1/status"},
     "https://[2001:db8::1]:8443/api/v1/status"),
    ({"target_host": "127.0.0.1", "scheme": "http", "path": "/a_b.c~d-e/"}, "http://127.0.0.1/a_b.c~d-e/"),
])
def test_check_http_builds_the_url(mock_run_ssh_command, kwargs, url):
    mcp_ssh.check_http(host="h", user="u", **kwargs)
    assert mock_run_ssh_command.call_args[0][2] == mcp_ssh.check_http_cmd(url)


@pytest.mark.parametrize("kwargs, error", [
    ({"target_host": "a b"}, mcp_ssh.TCP_TARGET_ERROR),
    ({"target_host": "user:pw@example.com"}, mcp_ssh.TCP_TARGET_ERROR),
    ({"target_host": "example.com/x"}, mcp_ssh.TCP_TARGET_ERROR),
    ({"target_host": "fe80::1%eth0"}, mcp_ssh.TCP_TARGET_ERROR),
    ({"scheme": "file"}, mcp_ssh.HTTP_SCHEME_ERROR),
    ({"scheme": "gopher"}, mcp_ssh.HTTP_SCHEME_ERROR),
    ({"target_port": 0}, mcp_ssh.TCP_PORT_ERROR),
    ({"target_port": 65536}, mcp_ssh.TCP_PORT_ERROR),
    ({"target_port": True}, mcp_ssh.TCP_PORT_ERROR),
    ({"target_port": "443"}, mcp_ssh.TCP_PORT_ERROR),
    ({"path": "healthz"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a?b=1"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a#b"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a%2e%2e/"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/../etc/passwd"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a/.."}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a b"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/a;id"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/$(id)"}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": "/" + "a" * 512}, mcp_ssh.HTTP_PATH_ERROR),
    ({"path": None}, mcp_ssh.HTTP_PATH_ERROR),
])
def test_check_http_rejects_bad_input(mock_run_ssh_command, kwargs, error):
    result = mcp_ssh.check_http(host="h", user="u", **{"target_host": "example.com", **kwargs})
    assert result == {"ok": False, "error": error}
    mock_run_ssh_command.assert_not_called()


def test_check_http_path_allows_dots_inside_names():
    assert mcp_ssh.is_valid_http_path("/a..b/.well-known/x")
    assert mcp_ssh.is_valid_http_path("/" + "a" * 511)


def test_check_http_curl_flags():
    cmd = mcp_ssh.check_http_cmd("https://example.com/")
    curl = cmd.split("out=$(curl ", 1)[1].split(");", 1)[0]
    assert curl.startswith("-q ")  # -q works only as the first argument
    assert "-o /dev/null" in curl and "--proto =http,https" in curl
    for flag in (" -L", "--location", " -k", "--insecure", " -D", " -i ", " -K", " -x "):
        assert flag not in curl


def _run_check_http(tmp_path, tools, env=None):
    """Runs check_http_cmd locally with fake curl / wget (name -> shell script body) first
    on PATH; returns (exit code, stdout, stderr)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("sh", "awk", "sed", "env", "printf"):
        path = shutil.which(tool)
        if path:
            os.symlink(path, bin_dir / tool)
    for name, body in tools.items():
        script = bin_dir / name
        script.write_text("#!/bin/sh\n" + body)
        script.chmod(0o755)
    cmd = mcp_ssh.check_http_cmd("http://app.internal/healthz")
    proc = subprocess.run([str(bin_dir / "sh"), "-c", cmd], capture_output=True, text=True,
                          env={"PATH": str(bin_dir), **(env or {})})
    return proc.returncode, proc.stdout, proc.stderr


def test_check_http_curl_output_strips_the_redirect_query(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {"curl": (
        "printf 'http_code: 302\\nredirect_url: https://sso.example/login?state=s3cr3t#x\\n'\n")})
    assert rc == 0
    assert out == "http_code: 302\nredirect_url: https://sso.example/login\n"


def test_check_http_passes_curl_failure_through(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {"curl": (
        "printf 'http_code: 503\\n'; echo 'curl: (22) The requested URL returned error: 503' >&2; exit 22\n")})
    assert rc == 22
    assert out == "http_code: 503\n"
    assert "error: 503" in err


def test_check_http_names_proxy_variables_without_values(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {"curl": "printf 'http_code: 200\\n'\n"},
                                   env={"https_proxy": "http://user:pw@proxy:3128", "NO_PROXY": "localhost"})
    assert rc == 0
    first = out.splitlines()[0]
    assert first.startswith("# proxy variables set: ")
    assert "https_proxy" in first and "NO_PROXY" in first and "pw" not in out


BUSYBOX_WGET = (
    'case "$1" in --version) echo "wget: unrecognized option"; exit 1 ;; esac\n'
    "echo 'Connecting to app.internal (10.0.0.5:80)' >&2\n"
    "echo '  HTTP/1.1 302 Found' >&2\n"
    "echo '  Set-Cookie: session=abc123' >&2\n"
    "echo '  Location: /login?next=%2F&token=t0k3n' >&2\n"
    "echo '  ' >&2\n"
    "echo '  HTTP/1.1 503 Service Unavailable' >&2\n"
    "echo 'wget: server returned error: HTTP/1.1 503 Service Unavailable' >&2\n"
    "exit 1\n"
)


def test_check_http_busybox_wget_keeps_status_location_and_messages(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {"wget": BUSYBOX_WGET})
    assert rc == 1
    assert out.splitlines() == [
        mcp_ssh.HTTP_WGET_HEADER,
        mcp_ssh.HTTP_BUSYBOX_WGET_NOTE,
        "Connecting to app.internal (10.0.0.5:80)",
        "  HTTP/1.1 302 Found",
        "  Location: /login",
        "  HTTP/1.1 503 Service Unavailable",
        "wget: server returned error: HTTP/1.1 503 Service Unavailable",
    ]


def test_check_http_gnu_wget_gets_no_config_and_no_redirects(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {"wget": (
        'case "$1" in --version) echo "GNU Wget 1.25.0"; exit 0 ;; esac\n'
        'echo "ARGS=$*" >&2\n'
        "echo '  HTTP/1.1 200 OK' >&2\n"
        "echo '  Content-Type: text/html' >&2\n"
    )})
    assert rc == 0
    lines = out.splitlines()
    assert lines[0] == mcp_ssh.HTTP_WGET_HEADER
    assert mcp_ssh.HTTP_BUSYBOX_WGET_NOTE not in lines
    assert "  HTTP/1.1 200 OK" in lines and "  Content-Type: text/html" not in lines
    args = next(line for line in lines if line.startswith("ARGS="))
    assert "--no-config" in args and "--max-redirect=0" in args and "--spider" in args


def test_check_http_without_curl_or_wget_exits_127(tmp_path):
    rc, out, err = _run_check_http(tmp_path, {})
    assert rc == 127
    assert mcp_ssh.HTTP_NO_CLIENT_ERROR in err


# ============================================================
# tail_keeping_header — the header row survives the tail
# ============================================================

def tail_with_header(lines):
    """The pipe that tail_keeping_header appends to a command."""
    return " | { IFS= read -r header && printf '%s\\n' \"$header\"; tail -n " + str(lines) + "; }"


def test_tail_keeping_header_command():
    assert mcp_ssh.tail_keeping_header("some cmd", 7) == "set -o pipefail; some cmd" + tail_with_header(7)


def run_in_bash(cmd):
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=10)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
class TestTailKeepingHeaderInBash:
    """Runs the generated command in a local bash, the same shell run_ssh_command uses remotely."""

    def test_more_rows_than_lines_keeps_header_and_last_rows(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("printf 'HEADER\\n1\\n2\\n3\\n4\\n5\\n'", 2))
        assert result.stdout == "HEADER\n4\n5\n"
        assert result.returncode == 0

    def test_fewer_rows_than_lines_returns_everything_once(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("printf 'HEADER\\n1\\n2\\n'", 50))
        assert result.stdout == "HEADER\n1\n2\n"

    def test_header_only(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("printf 'HEADER\\n'", 50))
        assert result.stdout == "HEADER\n"

    def test_header_whitespace_and_backslashes_preserved(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("printf '%s\\n' '  TIME   PID \\x  ' 'row'", 5))
        assert result.stdout == "  TIME   PID \\x  \nrow\n"

    def test_no_output_prints_nothing_and_keeps_exit_code(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("sh -c 'echo \"No coredumps found.\" >&2; exit 1'", 50))
        assert result.stdout == ""
        assert result.returncode == 1

    def test_missing_command_keeps_exit_code_127(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("no_such_command_xyz list", 50))
        assert result.stdout == ""
        assert result.returncode == 127

    def test_failure_after_output_keeps_exit_code(self):
        result = run_in_bash(mcp_ssh.tail_keeping_header("sh -c 'printf \"HEADER\\n1\\n\"; exit 3'", 50))
        assert result.stdout == "HEADER\n1\n"
        assert result.returncode == 3


# ============================================================
# get_installed_packages — dpkg lists only installed packages
# ============================================================

def test_installed_packages_dpkg_command(mock_run_ssh_command):
    mcp_ssh.get_installed_packages(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd.startswith(
        "set -o pipefail; if command -v dpkg-query >/dev/null 2>&1; then "
        "echo '# dpkg, tab-separated: package version architecture status source_package source_version'; "
    )
    assert (
        r"dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}"
        r"\t${source:Package}\t${source:Version}\n' | "
        r"""awk -F'\t' 'substr($4, 2, 1) == "i"'; elif"""
    ) in cmd


def test_installed_packages_apk_reads_database_for_origin(mock_run_ssh_command):
    mcp_ssh.get_installed_packages(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert (
        "elif [ -r /lib/apk/db/installed ]; then "
        "echo '# apk, tab-separated: package version architecture origin'; awk '"
    ) in cmd
    assert "' /lib/apk/db/installed; elif command -v apk" in cmd
    # the database is preferred; apk info -v (no origin) is only the fallback
    assert cmd.index("/lib/apk/db/installed") < cmd.index("apk info -v")


def test_installed_packages_rpm_command(mock_run_ssh_command):
    mcp_ssh.get_installed_packages(host="h", user="u")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert (
        "elif command -v rpm >/dev/null 2>&1; then "
        "echo '# rpm, tab-separated: package epoch version release architecture source_rpm'; "
        r"rpm -qa --qf '%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' | "
        r"""awk -F'\t' '$1 != "gpg-pubkey"'; elif"""
    ) in cmd


needs_bash_and_awk = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("awk") is None, reason="needs bash and awk"
)


@needs_bash_and_awk
def test_dpkg_installed_filter_drops_removed_packages():
    rows = [
        "bash\t5.2.15-2+b2\tamd64\tii \tbash\t5.2.15-2",
        "nginx-common\t1.26.3-3+deb13u10\tall\trc \tnginx\t1.26.3-3+deb13u10",  # removed, config left
        "linux-image-amd64\t6.1.90-1\tamd64\thi \tlinux-signed-amd64\t6.1.90+1",  # held, but installed
        "broken\t1.0\tamd64\tiH \tbroken\t1.0",
        "unpacked-only\t2.0\tamd64\tiU \tunpacked-only\t2.0",
        "half-configured\t2.0\tamd64\tiF \thalf-configured\t2.0",
        "openssh-server\t1:9.2p1-2+deb12u3\tamd64\tii \topenssh\t1:9.2p1-2+deb12u3",
        "reinst-required\t3.0\tamd64\tiiR\treinst-required\t3.0",
    ]
    result = subprocess.run(
        ["bash", "-c", mcp_ssh.DPKG_INSTALLED_FILTER],
        input="\n".join(rows) + "\n", capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout.splitlines() == [rows[0], rows[2], rows[6], rows[7]]


@needs_bash_and_awk
def test_rpm_packages_filter_drops_gpg_keys():
    rows = [
        "openssh-server\t0\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm",
        "gpg-pubkey\t0\t8483c65d\t5ccc5b19\t(none)\t(none)",
        "vim-data\t2\t9.1.083\t25.el10\tnoarch\tvim-9.1.083-25.el10.src.rpm",
        "gpg-pubkey-release\t0\t1.0\t1\tnoarch\tgpg-pubkey-release-1.0-1.src.rpm",  # a real package
    ]
    result = subprocess.run(
        ["bash", "-c", mcp_ssh.RPM_PACKAGES_FILTER],
        input="\n".join(rows) + "\n", capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout.splitlines() == [rows[0], rows[2], rows[3]]


APK_DB_SAMPLE = """C:Q1abcdefghijklmnopqrstuvwxyz0=
P:libcrypto3
V:3.3.2-r1
A:x86_64
S:1789456
I:4734976
T:Crypto library from openssl
U:https://www.openssl.org/
L:Apache-2.0
o:openssl
m:Natanael Copa <ncopa@alpinelinux.org>
t:1725386894
c:1234567890abcdef
D:so:libc.musl-x86_64.so.1
p:so:libcrypto.so.3=3
F:usr/lib
R:libcrypto.so.3
a:0:0:755
Z:Q1abcdefghijklmnopqrstuvwxyz0=

C:Q1zyxwvutsrqponmlkjihgfedcba0=
P:musl
V:1.2.5-r0
A:x86_64
o:musl
F:lib
R:ld-musl-x86_64.so.1

C:Q1zzzzzzzzzzzzzzzzzzzzzzzzzz0=
P:busybox-binsh
V:1.36.1-r29
A:x86_64
o:busybox
"""


@needs_bash_and_awk
@pytest.mark.parametrize("database", [APK_DB_SAMPLE, APK_DB_SAMPLE + "\n"])
def test_apk_database_to_tsv(database):
    """The last record is printed whether or not the file ends with an empty line."""
    result = subprocess.run(
        ["bash", "-c", mcp_ssh.APK_DB_TO_TSV],
        input=database, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0
    assert result.stdout == (
        "libcrypto3\t3.3.2-r1\tx86_64\topenssl\n"
        "musl\t1.2.5-r0\tx86_64\tmusl\n"
        "busybox-binsh\t1.36.1-r29\tx86_64\tbusybox\n"
    )


# ============================================================
# get_systemd_unit_definition
# ============================================================

def test_systemd_unit_definition_command(mock_run_ssh_command):
    mcp_ssh.get_systemd_unit_definition(daemon="paas_backend", host="h", user="u")
    assert mock_run_ssh_command.call_args[0][2] == "systemctl cat --no-pager -- paas_backend"


def test_systemd_unit_definition_builder_quotes_after_double_dash():
    assert mcp_ssh.systemd_unit_definition_cmd("user@1000.service") == "systemctl cat --no-pager -- user@1000.service"
    assert mcp_ssh.systemd_unit_definition_cmd("a--host-x") == "systemctl cat --no-pager -- a--host-x"


def test_systemd_unit_definition_forwards_ssh_args(mock_run_ssh_command):
    mcp_ssh.get_systemd_unit_definition(daemon="nginx", host="h", user="u", port=2222, password_env="pw",
                                        key_path="/k", timeout=7, accept_new_hostkey=True)
    assert mock_run_ssh_command.call_args[0] == (
        "h", "u", "systemctl cat --no-pager -- nginx", 2222, "pw", "/k", 7, True)


@pytest.mark.parametrize("daemon", ["nginx; cat /etc/shadow", "-Hroot@otherhost", "", None, "a" * 256, "x\n"])
def test_systemd_unit_definition_rejects_bad_names(daemon, mock_run_ssh_command):
    result = mcp_ssh.get_systemd_unit_definition(daemon=daemon, host="h", user="u")
    assert result["ok"] is False
    assert result["error"] == mcp_ssh.systemd_unit_name_error(daemon)
    mock_run_ssh_command.assert_not_called()


UNIT_FILE = """# /etc/systemd/system/paas_backend.service
[Unit]
Description=PaaS backend

[Service]
User=paas
WorkingDirectory=/opt/paas
EnvironmentFile=-/etc/default/paas
Environment="DB_PASSWORD=hunter2 two" "MODE=prod"
Environment=AMQP_URL=amqp://paas:s3cret@localhost:5672/ LOG_LEVEL=info
ExecStart=/opt/paas/venv/bin/python backend.py --api-key abc123
StandardError=append:/var/log/paas/backend.err
Restart=always

# /etc/systemd/system/paas_backend.service.d/override.conf
[Service]
Environment=API_TOKEN=xyz
"""


def test_systemd_unit_definition_redacts_secrets(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {
        "ok": True, "host": "h", "collected_at_utc": "t",
        "data": {"command": "c", "exit_code": 0, "stdout": UNIT_FILE, "stderr": ""},
    }
    result = mcp_ssh.get_systemd_unit_definition(daemon="paas_backend", host="h", user="u")
    out = result["data"]["stdout"]
    for secret in ("hunter2", "two", "s3cret", "abc123", "xyz"):
        assert secret not in out
    R = mcp_ssh.REDACTED
    assert f'Environment="DB_PASSWORD={R}" "MODE=prod"' in out
    assert f"AMQP_URL=amqp://paas:{R}@localhost:5672/ LOG_LEVEL=info" in out
    assert result["redaction"]["replaced"] == 4
    # the settings the tool is for are kept as they are
    for kept in ("# /etc/systemd/system/paas_backend.service.d/override.conf", "WorkingDirectory=/opt/paas",
                 "EnvironmentFile=-/etc/default/paas", "StandardError=append:/var/log/paas/backend.err",
                 "Restart=always", "User=paas"):
        assert kept in out


def test_systemd_unit_definition_keeps_error_results(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {"ok": False, "error": "Network error"}
    assert mcp_ssh.get_systemd_unit_definition(daemon="x", host="h", user="u") == {"ok": False, "error": "Network error"}


# ============================================================
# get_process_info — one process by pid and/or name
# ============================================================

def test_process_info_passes_pid_and_name_as_script_arguments(mock_run_ssh_command):
    mcp_ssh.get_process_info(host="h", user="u", pid=1460292, name="Web Content")
    cmd = mock_run_ssh_command.call_args[0][2]
    assert cmd == mcp_ssh.process_info_cmd(1460292, "Web Content")
    # the values are arguments of the fixed script, quoted, never part of it
    assert cmd.startswith(f"S={shlex.quote(mcp_ssh.PROCESS_INFO_SCRIPT)}; ")
    assert """sh -c "$S" sh 1460292 'Web Content'""" in cmd
    assert "Web Content" not in mcp_ssh.PROCESS_INFO_SCRIPT


@pytest.mark.parametrize("pid, name, args", [(42, None, "42 ''"), (None, "nginx", "'' nginx")])
def test_process_info_missing_argument_is_empty(pid, name, args, mock_run_ssh_command):
    mcp_ssh.get_process_info(host="h", user="u", pid=pid, name=name)
    assert mock_run_ssh_command.call_args[0][2].endswith(f'sh -c "$S" sh {args}')


def test_process_info_tries_root_first_and_falls_back_with_a_note():
    cmd = mcp_ssh.process_info_cmd(1, None)
    root, plain = cmd.split(mcp_ssh.AS_ROOT_PREFIX)[1].split("; fi; fi; ")
    assert root.startswith('if [ -n "$AS_ROOT" ]; then out=$($AS_ROOT sh -c "$S" sh 1 \'\' 2>/dev/null)')
    # "not found" (exit 3) from the root run is the answer: no plain re-run
    assert f'[ "$rc" -eq {mcp_ssh.PROCESS_INFO_NOT_FOUND} ]' in root
    assert plain == (f'if [ "$(id -u)" != 0 ]; then echo {shlex.quote(mcp_ssh.PROCESS_INFO_PLAIN_NOTE)}; fi; '
                     """sh -c "$S" sh 1 ''""")


def test_process_info_script_reads_no_environment():
    assert "environ" not in mcp_ssh.PROCESS_INFO_SCRIPT.replace("The environment", "")
    assert "/fd\"" in mcp_ssh.PROCESS_INFO_SCRIPT  # only counted: ls -A, grep -c


def test_process_info_script_is_valid_sh():
    for script in (mcp_ssh.PROCESS_INFO_SCRIPT, mcp_ssh.process_info_cmd(7, "nginx")):
        assert subprocess.run(["sh", "-n", "-c", script]).returncode == 0


@pytest.mark.parametrize("stdout, error", [
    ("no process with PID 4000000\n", "no process with PID 4000000"),
    ("# not run as root (no sudo -n / doas -n access): ...\nPID 1 is 'systemd', not 'nginx': the process may "
     "have exited and its PID been given to another one\n",
     "PID 1 is 'systemd', not 'nginx': the process may have exited and its PID been given to another one"),
    ("", "Process not found"),
])
def test_process_info_not_found_becomes_the_error(stdout, error, mock_run_ssh_command):
    mock_run_ssh_command.return_value = {
        "ok": False, "host": "h", "collected_at_utc": "t",
        "data": {"command": "c", "exit_code": mcp_ssh.PROCESS_INFO_NOT_FOUND, "stdout": stdout, "stderr": ""},
    }
    result = mcp_ssh.get_process_info(host="h", user="u", pid=1, name="nginx")
    assert result["ok"] is False and result["error"] == error


def test_process_info_keeps_a_timeout_error(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {
        "ok": False, "host": "h", "collected_at_utc": "t", "error": "The command probably timed out",
        "data": {"command": "c", "exit_code": 124, "stdout": "", "stderr": ""},
    }
    assert mcp_ssh.get_process_info(host="h", user="u", pid=1)["error"] == "The command probably timed out"


def test_process_info_redacts_the_command_line(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {
        "ok": True, "host": "h", "collected_at_utc": "t",
        "data": {"command": "c", "exit_code": 0, "stderr": "",
                 "stdout": "=== PID 7 (sh)\n# ps\n  7  1 root R 0 9 sh -c loop busy --password=hunter2\n"},
    }
    result = mcp_ssh.get_process_info(host="h", user="u", pid=7)
    assert "hunter2" not in result["data"]["stdout"] and "--password=<redacted>" in result["data"]["stdout"]
    assert result["redaction"]["replaced"] == 1
