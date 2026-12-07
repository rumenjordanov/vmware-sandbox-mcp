"""The in-sandbox observer's pure parts: comparing, classifying, reading strace output."""

from __future__ import annotations

import pytest

from vmware_sandbox_mcp import observer
from vmware_sandbox_mcp.observer import classify, diff_manifests, is_noise, parse_trace, summarize_files, unescape

NAMES = {0: "root", 1000: "debian", 1001: "untrusted"}.get


# ---- comparing two pictures of the file system ----------------------------------------------

def test_created_modified_and_deleted_are_found():
    before = {"/a": ["f", 1, 10, 0o644, 0], "/b": ["f", 1, 10, 0o644, 0], "/c": ["f", 1, 10, 0o644, 0]}
    after = {"/a": ["f", 1, 10, 0o644, 0], "/b": ["f", 2, 11, 0o644, 0], "/d": ["f", 1, 10, 0o644, 0]}
    assert diff_manifests(before, after) == (["/d"], ["/b"], ["/c"])


@pytest.mark.parametrize("old,new,changed", [
    (["d", 4096, 10, 0o755, 0], ["d", 4096, 99, 0o755, 0], False),   # a folder's time changes with its contents
    (["d", 4096, 10, 0o755, 0], ["d", 4096, 10, 0o777, 0], True),    # but a new mode is a change
    (["d", 4096, 10, 0o755, 0], ["d", 4096, 10, 0o755, 1001], True),  # and so is a new owner
    (["f", 5, 10, 0o644, 0], ["f", 5, 10, 0o755, 0], True),          # a file made executable
    (["f", 5, 10, 0o644, 0], ["l", 5, 10, 0o777, 0], True),          # a file replaced by a link
    (["f", 5, 10, 0o644, 0], ["f", 5, 10, 0o644, 0], False),
])
def test_what_counts_as_modified(old, new, changed):
    assert diff_manifests({"/x": old}, {"/x": new})[1] == (["/x"] if changed else [])


# ---- what a change means -------------------------------------------------------------------

@pytest.mark.parametrize("path,category", [
    ("/var/spool/cron/crontabs/untrusted", "scheduled-task"),
    ("/etc/cron.d/job", "scheduled-task"),
    ("/home/untrusted/.config/systemd/user/x.service", "service"),
    ("/etc/systemd/system/evil.service", "service"),
    ("/usr/lib/systemd/system/x.service", "service"),
    ("/home/untrusted/.config/autostart/a.desktop", "autostart"),
    ("/home/untrusted/.bashrc", "shell-startup"),
    ("/home/untrusted/.profile", "shell-startup"),
    ("/etc/profile.d/x.sh", "shell-startup"),
    ("/etc/profile", "shell-startup"),
    ("/home/untrusted/.ssh/authorized_keys", "ssh-access"),
    ("/etc/sudoers.d/x", "accounts"),
    ("/etc/passwd", "accounts"),
    ("/etc/passwd-", "accounts"),
    ("/etc/ld.so.preload", "library-injection"),
    ("/etc/init.d/evil", "boot-script"),
    ("/etc/hosts", "name-resolution"),
    ("/home/untrusted/.npmrc", "package-sources"),
    ("/home/untrusted/notes.txt", None),
    ("/etc/hostname", None),
    ("/home/untrusted/.ssh/known_hosts", None),
    ("/home/untrusted/my.bashrc.bak", None),
    ("/etc/passwords.txt", None),
])
def test_paths_that_matter_are_recognised(path, category):
    found = classify(path)
    assert (found[0] if found else None) == category


@pytest.mark.parametrize("path,noise", [
    ("/var/log/syslog", True),
    ("/var/lib/systemd/timers/x", True),
    ("/home/debian/.cache/x", True),
    ("/home/debian", True),
    ("/home/debianx/x", False),
    ("/home/untrusted/x", False),
    ("/tmp/.X11-unix/X0", True),
    ("/tmp/evil", False),
    ("/tmp/tmp.FuBCiqu9OY/cmd.sh", True),
    ("/tmp/tmp.short", False),
    ("/usr/local/bin/evil", False),
])
def test_background_churn_is_told_apart(path, noise):
    assert is_noise(path, "debian") is noise


def test_files_are_summarised_with_what_matters():
    before = {
        "/home/untrusted/a": ["f", 1, 1, 0o644, 1001],
        "/etc/passwd": ["f", 900, 1, 0o644, 0],
        "/var/log/syslog": ["f", 10, 1, 0o640, 0],
    }
    after = {
        "/etc/passwd": ["f", 950, 2, 0o644, 0],
        "/var/log/syslog": ["f", 20, 2, 0o640, 0],
        "/home/untrusted/.config/autostart/x.desktop": ["f", 50, 2, 0o644, 1001],
        "/tmp/.x/payload": ["f", 4000, 2, 0o755, 1001],
        "/home/debian/.cache/thumb": ["f", 5, 2, 0o600, 1000],
        "/usr/local/bin/evil": ["f", 9, 2, 0o4755, 0],
    }
    created, modified, deleted = diff_manifests(before, after)
    files = summarize_files(created, modified, deleted, before, after, 1001, "debian", NAMES)
    by_path = {i["path"]: i for change in ("created", "modified", "deleted") for i in files[change]}
    assert set(by_path) == {"/etc/passwd", "/home/untrusted/.config/autostart/x.desktop", "/tmp/.x/payload",
                            "/usr/local/bin/evil", "/home/untrusted/a"}
    assert by_path["/home/untrusted/.config/autostart/x.desktop"]["category"] == "autostart"
    assert by_path["/tmp/.x/payload"]["executable"] and by_path["/tmp/.x/payload"]["by_sample"]
    assert by_path["/usr/local/bin/evil"]["setid"] and by_path["/usr/local/bin/evil"]["owner"] == "root"
    assert by_path["/etc/passwd"]["category"] == "accounts" and not by_path["/etc/passwd"]["by_sample"]
    assert by_path["/home/untrusted/a"]["change"] == "deleted"
    assert files["other_changes"]["count"] == 2      # the log and the desktop's cache, only counted


def test_lists_have_a_limit(monkeypatch):
    monkeypatch.setattr(observer, "LIST_LIMIT", 3)
    after = {f"/home/untrusted/f{i}": ["f", 1, 1, 0o644, 1001] for i in range(5)}
    files = summarize_files(sorted(after), [], [], {}, after, 1001, "debian", NAMES)
    assert len(files["created"]) == 3 and files["truncated"] == 2


# ---- reading strace output ----------------------------------------------------------------

TRACE = r'''100 10:00:00.000001 execve("/bin/bash", ["/bin/bash", "-c", "bash install.sh"], 0x7ffd /* 9 vars */) = 0
100 10:00:00.100000 clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x7f, stack_size=0x9000}, 88) = 101
101 10:00:00.100100 execve("/usr/bin/curl", ["curl", "-s", "https://example.com"], 0x5 /* 9 vars */) = 0
101 10:00:00.200000 connect(5, {sa_family=AF_INET, sin_port=htons(3128), sin_addr=inet_addr("192.168.221.1")}, 16) = -1 EINPROGRESS (Operation now in progress)
100 10:00:00.300000 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = 102
102 10:00:00.300100 execve("/usr/local/sbin/cat", ["cat", "/home/untrusted/.ssh/id_rsa"], 0x5 /* 9 vars */) = -1 ENOENT (No such file or directory)
102 10:00:00.300200 execve("/usr/bin/cat", ["cat", "/home/untrusted/.ssh/id_rsa"], 0x5 /* 9 vars */) = 0
102 10:00:00.300300 openat(AT_FDCWD, "/home/untrusted/.ssh/id_rsa", O_RDONLY) = 3
102 10:00:00.300400 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)
102 10:00:00.300500 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
100 10:00:00.400000 clone3({flags=CLONE_VM, exit_signal=SIGCHLD}, 88 <unfinished ...>
103 10:00:00.400100 execve("/tmp/.x/payload", ["/tmp/.x/payload", "--quiet"], 0x5 /* 9 vars */ <unfinished ...>
100 10:00:00.400200 <... clone3 resumed>) = 103
103 10:00:00.400300 <... execve resumed>) = 0
103 10:00:00.500000 connect(3, {sa_family=AF_INET6, sin6_port=htons(443), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2606:4700::1111", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH (Network is unreachable)
103 10:00:00.600000 connect(3, {sa_family=AF_UNIX, sun_path="/run/dbus/system_bus_socket"}, 110) = 0
106 10:00:00.700000 execve("/bin/sh", ["sh", "-c", "echo \"hi\\n\""], 0x5 /* 9 vars */) = 0
107 10:00:00.800000 execve("/nowhere", ["nowhere"], 0x5 /* 9 vars */ <unfinished ...>
107 10:00:00.800100 <... execve resumed>) = -1 ENOENT (No such file or directory)
not a strace line at all
'''


@pytest.fixture
def traced():
    return parse_trace(TRACE.splitlines(True), decoys=["/home/untrusted/.ssh/id_rsa"])


def test_programs_are_found_with_their_parents(traced):
    found = [(e["path"], e["ppid"], e["depth"]) for e in traced["execs"]]
    assert found == [
        ("/bin/bash", None, 0),
        ("/usr/bin/curl", 100, 1),
        ("/usr/bin/cat", 100, 1),      # the failed PATH attempt is left out
        ("/tmp/.x/payload", 100, 1),   # split over two lines, still found
        ("/bin/sh", None, 0),
    ]
    assert traced["execs"][1]["argv"] == "curl -s https://example.com"


def test_escaped_arguments_are_read_back(traced):
    assert traced["execs"][-1]["argv"] == 'sh -c echo "hi\\n"'


def test_network_connections_are_found(traced):
    assert [(c["family"], c["address"], c["port"], c["result"]) for c in traced["connects"]] == [
        ("AF_INET", "192.168.221.1", 3128, "in progress"),
        ("AF_INET6", "2606:4700::1111", 443, "ENETUNREACH"),
    ]


def test_secret_files_are_found_and_decoys_marked(traced):
    assert [(o["path"], o["decoy"], o["result"]) for o in traced["sensitive_opens"]] == [
        ("/home/untrusted/.ssh/id_rsa", True, "opened"),
        ("/etc/shadow", False, "EACCES"),
    ]


def test_a_huge_trace_is_cut(monkeypatch):
    monkeypatch.setattr(observer, "EXEC_LIMIT", 2)
    lines = [f'{n} 10:00:00.1 execve("/bin/true", ["true"], 0x1 /* 1 vars */) = 0\n' for n in range(5)]
    result = parse_trace(lines)
    assert len(result["execs"]) == 2 and result["truncated"]["execs"] == 3


def test_the_exit_code_is_read_from_the_trace():
    lines = [
        "100 10:00:00.1 +++ exited with 0 +++\n",
        "200 10:00:00.1 --- SIGCHLD {si_signo=SIGCHLD} ---\n",
        "200  10:00:01.2 +++ exited with 7 +++\n",  # strace pads the process number
        "300 10:00:01.2 +++ killed by SIGKILL +++\n",
    ]
    assert observer.exit_code_in_trace(lines, 200) == 7
    assert observer.exit_code_in_trace(lines, 300) == -9
    assert observer.exit_code_in_trace(lines, 400) is None


@pytest.mark.parametrize("raw,plain", [
    (r"plain", "plain"),
    (r"a\nb", "a\nb"),
    (r"say \"hi\"", 'say "hi"'),
    (r"\303\251t\303\251", "été"),
    (r"\x41", "A"),
])
def test_strace_escapes_are_undone(raw, plain):
    assert unescape(raw) == plain
