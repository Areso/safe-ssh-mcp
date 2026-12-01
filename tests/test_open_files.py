"""Tests for get_open_files: input checks, the command, and OPEN_FILES_SCRIPT run on a fake /proc
(with a fake stat, so the tests run anywhere, not only on Linux)."""
import shutil
import subprocess

import pytest

import mcp_ssh

BASE = {"host": "h", "user": "u"}


# ============================================================
# Input checks: nothing is sent to the host
# ============================================================

@pytest.mark.parametrize("kwargs, error", [
    ({"pid": 0}, mcp_ssh.PID_ERROR),
    ({"pid": True}, mcp_ssh.PID_ERROR),
    ({"pid": "123"}, mcp_ssh.PID_ERROR),
    ({"path": "var/log"}, mcp_ssh.OPEN_FILES_PATH_ERROR),
    ({"path": ""}, mcp_ssh.OPEN_FILES_PATH_ERROR),
    ({"path": "/var/$(id)"}, mcp_ssh.OPEN_FILES_PATH_ERROR),
    ({"path": "/var/log;id"}, mcp_ssh.OPEN_FILES_PATH_ERROR),
    ({"path": 5}, mcp_ssh.OPEN_FILES_PATH_ERROR),
    ({"deleted_only": "yes"}, "Invalid value of deleted_only, should be Boolean"),
    ({"lines": 0}, mcp_ssh.LINES_ERROR),
    ({"lines": 1001}, mcp_ssh.LINES_ERROR),
])
def test_bad_input_never_reaches_the_host(mock_run_ssh_command, kwargs, error):
    assert mcp_ssh.get_open_files(**BASE, **kwargs) == {"ok": False, "error": error}
    mock_run_ssh_command.assert_not_called()


@pytest.mark.parametrize("name", ["a$b", "a;b", "a" * 16, " nginx"])
def test_bad_name_never_reaches_the_host(mock_run_ssh_command, name):
    result = mcp_ssh.get_open_files(**BASE, name=name)
    assert result["ok"] is False and result["error"] == mcp_ssh.process_name_error(name)
    mock_run_ssh_command.assert_not_called()


@pytest.mark.parametrize("path, normalized", [
    ("/var/log/", "/var/log"), ("//var//log/../lib", "/var/lib"), ("/", "/"), ("/var/./tmp", "/var/tmp"),
])
def test_path_is_normalized(mock_run_ssh_command, path, normalized):
    mcp_ssh.get_open_files(**BASE, path=path)
    assert mock_run_ssh_command.call_args.args[2] == mcp_ssh.open_files_cmd(None, None, normalized, False, 200)


def test_default_call(mock_run_ssh_command):
    mcp_ssh.get_open_files(**BASE)
    assert mock_run_ssh_command.call_args.args[2] == mcp_ssh.open_files_cmd(None, None, None, False, 200)


def test_values_reach_the_script_only_as_quoted_arguments():
    cmd = mcp_ssh.open_files_cmd(123, "Web Content", "/var/log", True, 50)
    assert cmd.endswith("""sh -c "$S" sh 123 'Web Content' /var/log 1 50""")
    assert cmd.count('$AS_ROOT sh -c "$S" sh 123 ') == 1
    assert "Web Content" not in mcp_ssh.OPEN_FILES_SCRIPT


def test_no_process_is_an_error(mock_run_ssh_command):
    mock_run_ssh_command.return_value = {
        "ok": False, "host": "h",
        "data": {"command": "x", "exit_code": mcp_ssh.OPEN_FILES_NOT_FOUND,
                 "stdout": "no process named 'nginx'\n", "stderr": ""},
    }
    assert mcp_ssh.get_open_files(**BASE, name="nginx")["error"] == "no process named 'nginx'"


def test_as_root_script_cmd_counts_the_answer_codes_as_answers():
    cmd = mcp_ssh.as_root_script_cmd("echo hi", ["", "a b"], "# note", (0, 3))
    assert """out=$($AS_ROOT sh -c "$S" sh '' 'a b' 2>/dev/null); rc=$?; """ in cmd
    assert 'if [ "$rc" -eq 0 ] || [ "$rc" -eq 3 ]; then ' in cmd
    assert cmd.endswith("""echo '# note'; fi; sh -c "$S" sh '' 'a b'""")


# ============================================================
# OPEN_FILES_SCRIPT on a fake /proc
# ============================================================

# pid -> (comm, {fd: link target as the kernel shows it})
PROCESSES = {
    100: ("nginx", {0: "/dev/null", 3: "socket:[123]", 4: "/var/log/nginx/access.log (deleted)",
                    5: "/var/log/nginx/error.log", 6: "pipe:[55]", 7: "anon_inode:[eventpoll]",
                    8: "/memfd:jit (deleted)", 9: "/proc/stat"}),
    101: ("nginx", {4: "/var/log/nginx/access.log (deleted)", 5: "/var/log/nginx/error.log"}),
    200: ("mysqld", {3: "/var/lib/mysql/ibdata1", 6: "/tmp/#117483 (deleted)", 9: "/var/tmp/big.tmp (deleted)"}),
    300: ("Web Content", {0: "/dev/pts/0", 3: "/home/u/notes.txt", 4: "/var/log/nginx-other.log"}),
}
# device 64514 = 252:2 (/var), 64513 = 252:1 (/)
MOUNTINFO = "25 1 252:1 / / rw - ext4 /dev/vda1 rw\n26 25 252:2 / /var rw - ext4 /dev/vdb1 rw\n"
# stat -L -c '%s %b %B %d %i' PATH: access.log is one file (same device and inode) in two processes
FAKE_STAT = """case "$4" in
*/100/fd/4|*/101/fd/4) echo '1048576 2048 512 64514 11' ;;
*/200/fd/9) echo '5000000 9768 512 64514 22' ;;
*/200/fd/6) echo '0 0 512 64513 33' ;;
*) echo '100 8 512 64513 99' ;;
esac"""
REAL_TOOLS = ("ls", "awk", "sort", "head", "cut", "grep", "cat", "id")


@pytest.fixture(scope="module")
def fake_host(tmp_path_factory):
    root = tmp_path_factory.mktemp("openfiles")
    proc = root / "proc"
    for pid, (comm, fds) in PROCESSES.items():
        (proc / str(pid) / "fd").mkdir(parents=True)
        (proc / str(pid) / "comm").write_text(comm + "\n")
        for fd, target in fds.items():
            (proc / str(pid) / "fd" / str(fd)).symlink_to(target)
    (proc / "self").mkdir()
    (proc / "self" / "mountinfo").write_text(MOUNTINFO)
    bin_dir = root / "bin"
    bin_dir.mkdir()
    for tool in REAL_TOOLS:
        (bin_dir / tool).symlink_to(shutil.which(tool))
    (bin_dir / "stat").write_text("#!/bin/sh\n" + FAKE_STAT + "\n")
    (bin_dir / "stat").chmod(0o755)
    return proc, bin_dir


def run_script(fake_host, pid="", name="", path="", deleted="0", lines="200"):
    proc, bin_dir = fake_host
    script = mcp_ssh.OPEN_FILES_SCRIPT.replace("/proc/", f"{proc}/")
    return subprocess.run(["/bin/sh", "-c", script, "sh", str(pid), name, path, deleted, str(lines)],
                          capture_output=True, text=True, env={"PATH": str(bin_dir)})


def rows(stdout):
    return [line.split("\t") for line in stdout.splitlines() if not line.startswith("#")]


def test_deleted_only_largest_first_and_totalled_per_filesystem(fake_host):
    result = run_script(fake_host, deleted="1")
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert rows(result.stdout) == [
        ["PID", "COMMAND", "FD", "MODE", "SIZE", "ON_DISK", "PATH"],
        ["200", "mysqld", "9", "rw", "5000000", "5001216", "/var/tmp/big.tmp", "deleted"],
        ["100", "nginx", "4", "rw", "1048576", "1048576", "/var/log/nginx/access.log", "deleted"],
        ["101", "nginx", "4", "rw", "1048576", "1048576", "/var/log/nginx/access.log", "deleted"],
        ["200", "mysqld", "6", "rw", "0", "0", "/tmp/#117483", "deleted"],
    ]  # not /memfd:jit: memory, not disk
    head, _, per_fs = next(l for l in lines if l.startswith("# deleted")).partition(" on disk: ")
    # access.log counted once: 3 files; /var has big.tmp and access.log
    assert head == "# deleted files still open: 3 (each counted once), 5.8 MiB"
    assert sorted(per_fs.split("; ")) == ["/ 0 B", "/var 5.8 MiB"]
    assert lines[-1] == ("# also open, not listed: 5 files, not deleted, 1 sockets, 1 pipes, "
                         "1 anon_inodes, 2 /dev, 2 other")


def test_one_process_sorted_by_fd(fake_host):
    result = run_script(fake_host, pid=100)
    assert result.stdout.splitlines() == [
        "PID\tCOMMAND\tFD\tMODE\tSIZE\tON_DISK\tPATH",
        "100\tnginx\t4\trw\t1048576\t1048576\t/var/log/nginx/access.log\tdeleted",
        "100\tnginx\t5\trw\t100\t4096\t/var/log/nginx/error.log",
        "# also open, not listed: 1 sockets, 1 pipes, 1 anon_inodes, 1 /dev, 2 other",
    ]


def test_by_name_every_process_with_it(fake_host):
    assert [r[:3] for r in rows(run_script(fake_host, name="nginx").stdout)[1:]] == [
        ["100", "nginx", "4"], ["100", "nginx", "5"], ["101", "nginx", "4"], ["101", "nginx", "5"]]
    assert [r[:3] for r in rows(run_script(fake_host, name="Web Content").stdout)[1:]] == [
        ["300", "Web Content", "3"], ["300", "Web Content", "4"]]


def test_path_is_a_directory_prefix_not_a_string_prefix(fake_host):
    result = run_script(fake_host, path="/var/log/nginx")
    assert [r[6] for r in rows(result.stdout)[1:]] == [
        "/var/log/nginx/access.log", "/var/log/nginx/error.log",
        "/var/log/nginx/access.log", "/var/log/nginx/error.log",
    ]  # not /var/log/nginx-other.log
    assert "# also open" not in result.stdout


def test_path_of_one_file(fake_host):
    assert [r[:3] for r in rows(run_script(fake_host, path="/var/lib/mysql/ibdata1").stdout)[1:]] == [
        ["200", "mysqld", "3"]]


def test_lines_caps_the_rows_and_says_so(fake_host):
    result = run_script(fake_host, lines=2)
    assert len(rows(result.stdout)) == 3  # the header and 2 rows
    assert "# showing the first 2 of 9 matching open files" in result.stdout


def test_nothing_matches(fake_host):
    assert run_script(fake_host, path="/srv").stdout == "# no open file matches\n"


@pytest.mark.parametrize("args, message", [
    ({"pid": 999}, "no process with PID 999"),
    ({"name": "postgres"}, "no process named 'postgres'"),
    ({"pid": 100, "name": "mysqld"},
     "PID 100 is not 'mysqld': the process may have exited and its PID been given to another one"),
])
def test_no_such_process(fake_host, args, message):
    result = run_script(fake_host, **args)
    assert result.returncode == mcp_ssh.OPEN_FILES_NOT_FOUND
    assert result.stdout == message + "\n"
