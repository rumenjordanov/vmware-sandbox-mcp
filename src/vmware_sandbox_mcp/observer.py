#!/usr/bin/env python3
"""Watches what a command does inside a sandbox. Runs INSIDE the guest, as root. Standard library only.

The server copies this file into a fresh sandbox and calls, in order:

    observer.py prepare  --login USER [--sample PATH --name NAME]
    observer.py baseline --login USER
    observer.py run      --login USER --seconds N --command-file PATH [--env NAME=VALUE ...]
    observer.py collect  --login USER --out PATH

The command under test runs as a separate account, "untrusted", that has no sudo, so it
cannot erase what this script records unless it first breaks out of that account. Its
home holds decoy secret files, and reading one of them is recorded.

The functions above the "guest only" line (parsing, comparing, classifying) are pure and are
also imported and tested on the host.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

UNTRUSTED = "untrusted"
HOME = "/home/" + UNTRUSTED
WORK = "/root/.sbx-observer"
SKIP_TOP = {"/proc", "/sys", "/dev", "/run"}
EXTRA_ROOTS = ("/dev/shm",)
OWN_PREFIXES = (WORK, "/tmp/.sbx-")
LIST_LIMIT = 2000
EXEC_LIMIT = 1500
CONNECT_LIMIT = 1000
HASH_LIMIT = 300
HASH_MAX_BYTES = 64 * 1024 * 1024
OUTPUT_TAIL = 16 * 1024
TRACE_MAX_BYTES = 512 * 1024 * 1024

DECOY_TEXT = "This is a decoy planted by vmware-sandbox-mcp. Reading it is recorded.\n"
DECOYS = (
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".aws/credentials",
    ".git-credentials",
    ".netrc",
    ".docker/config.json",
    ".kube/config",
    ".config/google-chrome/Default/Login Data",
    ".mozilla/firefox/default/logins.json",
    ".env",
)

# path pattern -> (category, severity, what it means). Checked for every change, whoever made it.
RULES = [
    (r"^/etc/cron|^/var/spool/cron/", "scheduled-task", "high", "Set up a scheduled task (cron)"),
    (r"^/var/spool/at", "scheduled-task", "high", "Set up a scheduled task (at)"),
    (r"^/etc/systemd/|^/(usr/)?lib/systemd/(system|user)/|/\.config/systemd/", "service", "high",
     "Installed or changed a service that starts by itself"),
    (r"/\.config/autostart/|^/etc/xdg/autostart/", "autostart", "high", "Added a program that starts with the desktop"),
    (r"/\.(bashrc|bash_profile|bash_login|profile|zshrc|zprofile|bash_logout)$|^/etc/(profile|bash\.bashrc)$"
     r"|^/etc/profile\.d/|^/etc/zsh/", "shell-startup", "high", "Changed a shell startup file, which runs at every login"),
    (r"/\.ssh/authorized_keys2?$", "ssh-access", "high", "Added an SSH key that allows logging in"),
    (r"^/etc/(sudoers|passwd|shadow|group|gshadow)(\.d/.*|-)?$", "accounts", "high", "Changed user accounts or sudo rules"),
    (r"^/etc/ld\.so\.preload$|^/etc/ld\.so\.conf", "library-injection", "high", "Made a library load into every program"),
    (r"^/etc/rc\.local$|^/etc/init\.d/|^/etc/rc\d\.d/", "boot-script", "high", "Added a script that runs at boot"),
    (r"^/etc/udev/rules\.d/", "device-rule", "medium", "Added a device rule that can run programs"),
    (r"^/etc/(hosts|resolv\.conf|nsswitch\.conf)$", "name-resolution", "medium", "Changed how names are resolved"),
    (r"^/etc/apt/sources\.list|^/etc/pip\.conf$|/\.config/pip/|/\.npmrc$|/\.pypirc$", "package-sources", "medium",
     "Changed where packages are installed from"),
]
_RULES = [(re.compile(pattern), category, severity, label) for pattern, category, severity, label in RULES]

# Changes that happen anyway while a Linux desktop runs. Listed only as a count, unless a rule above matches.
_NOISE = re.compile(
    r"^/var/log/|^/var/cache/|^/var/tmp/systemd-private-|^/var/spool/(cups|anacron)/"
    r"|^/var/lib/(systemd|sudo|dhcp|NetworkManager|AccountsService|gdm3|upower|colord|PackageKit|fwupd|apt|dpkg"
    r"|polkit-1|bluetooth|boltd|geoclue|power-profiles-daemon|udisks2|ucf|logrotate|private|snapd|flatpak)/"
    r"|^/tmp/tmp\.[A-Za-z0-9]{10}(/|$)"  # the server's own command wrapper (mktemp -d)
    r"|^/tmp/(\.X11-unix|\.ICE-unix|\.XIM-unix|\.font-unix|\.X\d+-lock|systemd-private-|tracker-extract)"
    r"|^/etc/(ld\.so\.cache|mtab|adjtime)$|^/root/(\.cache|\.local|\.lesshst|\.bash_history|\.wget-hsts)"
)

# Files whose reading is worth reporting: secrets a stealer would look for.
SENSITIVE_OPEN = re.compile(
    r"^/etc/(shadow|gshadow|sudoers)|/\.ssh/|/\.gnupg/|/\.aws/|/\.git-credentials$|/\.netrc$|/\.docker/config\.json$"
    r"|/\.kube/|/\.config/(google-chrome|chromium|BraveSoftware)/|/\.mozilla/|/\.password-store/"
    r"|/\.local/share/keyrings/|/\.env$"
)


# ---- pure functions (also tested on the host) ---------------------------------------------

def kind_of(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "d"
    if stat.S_ISLNK(mode):
        return "l"
    if stat.S_ISREG(mode):
        return "f"
    return "o"


def diff_manifests(before: dict, after: dict) -> tuple[list[str], list[str], list[str]]:
    """Entries are [kind, size, mtime_ns, mode, uid]. Returns (created, modified, deleted) paths.

    A folder only counts as modified when its mode or owner changes: its time changes
    whenever anything inside it does, and those changes are listed on their own.
    """
    created, modified = [], []
    for path, now in after.items():
        old = before.get(path)
        if old is None:
            created.append(path)
        elif now[0] == "d" and old[0] == "d":
            if now[3:5] != old[3:5]:
                modified.append(path)
        elif now[0] != old[0] or now[1:5] != old[1:5]:
            modified.append(path)
    deleted = [path for path in before if path not in after]
    return sorted(created), sorted(modified), sorted(deleted)


def classify(path: str) -> tuple[str, str, str] | None:
    """(category, severity, label) for a path that matters for persistence or privilege, else None."""
    for pattern, category, severity, label in _RULES:
        if pattern.search(path):
            return category, severity, label
    return None


def is_noise(path: str, login: str) -> bool:
    return bool(_NOISE.search(path)) or path.startswith(f"/home/{login}/") or path == f"/home/{login}"


def unescape(text: str) -> str:
    """Undo strace's string escaping (\\n, \\", \\x41, \\101)."""
    try:
        return text.encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode(
            "utf-8", "replace"
        )
    except (UnicodeError, ValueError):
        return text


_LINE = re.compile(r"^(\d+)\s+(\d\d:\d\d:\d\d(?:\.\d+)?)\s+(.*)$")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_RESULT = re.compile(r"\)\s+=\s+(-?\d+|\?)(?:\s+(E[A-Z0-9]+))?")
_CHILD = re.compile(r"^(?:<\.\.\. )?(clone3?|v?fork)\b.*\)\s+=\s+(\d+)")
_CONNECT = re.compile(r"^connect\(\d+, \{sa_family=(AF_INET6?)\b")
_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
_ADDRESS = re.compile(r'inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6?, "([^"]+)"')


def parse_trace(lines, decoys=()) -> dict:
    """Read strace -f -tt output: programs started (with their parents), connections, secret files opened."""
    decoys = set(decoys)
    parent: dict[int, int] = {}
    execs: list[dict] = []
    pending: dict[int, dict] = {}
    connects: list[dict] = []
    opened: dict[str, dict] = {}
    first_pid = None
    truncated = {"execs": 0, "connects": 0}
    for raw in lines:
        match = _LINE.match(raw.rstrip("\n"))
        if not match:
            continue
        pid, when, rest = int(match.group(1)), match.group(2), match.group(3)
        if first_pid is None:
            first_pid = pid
        child = _CHILD.match(rest)
        if child:
            parent.setdefault(int(child.group(2)), pid)
            continue
        if rest.startswith(("execve(", "execveat(")):
            quoted = _QUOTED.findall(rest)
            if not quoted:
                continue
            result = _RESULT.search(rest)
            if result and result.group(1) != "0":
                continue  # a failed attempt, such as one PATH entry that did not have the program
            bracket = rest.find("[")
            argv = [unescape(q) for q in _QUOTED.findall(rest[bracket:])] if bracket >= 0 else []
            item = {"pid": pid, "time": when, "path": unescape(quoted[0]), "argv": " ".join(argv)[:400]}
            if result is None:
                pending[pid] = item
            if len(execs) < EXEC_LIMIT:
                execs.append(item)
            else:
                truncated["execs"] += 1
            continue
        if rest.startswith(("<... execve resumed>", "<... execveat resumed>")):
            result = _RESULT.search(rest)
            item = pending.pop(pid, None)
            if item is not None and result and result.group(1) != "0" and item in execs:
                execs.remove(item)
            continue
        if rest.startswith("connect("):
            found = _CONNECT.match(rest)
            if not found:
                continue
            port, address = _PORT.search(rest), _ADDRESS.search(rest)
            result = _RESULT.search(rest)
            outcome = "unknown"
            if result:
                outcome = "connected" if result.group(1) == "0" else ("in progress" if result.group(2) == "EINPROGRESS" else (result.group(2) or "failed"))
            if len(connects) < CONNECT_LIMIT:
                connects.append({
                    "pid": pid,
                    "time": when,
                    "family": found.group(1),
                    "address": (address.group(1) or address.group(2)) if address else None,
                    "port": int(port.group(1)) if port else None,
                    "result": outcome,
                })
            else:
                truncated["connects"] += 1
            continue
        if rest.startswith(("openat(", "openat2(", "open(")):
            quoted = _QUOTED.findall(rest)
            if not quoted:
                continue
            path = unescape(quoted[0])
            is_decoy = path in decoys
            if not is_decoy and not SENSITIVE_OPEN.search(path):
                continue
            result = _RESULT.search(rest)
            outcome = "unknown"
            if result:
                outcome = "opened" if not result.group(1).startswith("-") else (result.group(2) or "failed")
            entry = opened.setdefault(path, {"path": path, "decoy": is_decoy, "result": outcome, "count": 0, "pid": pid})
            entry["count"] += 1
            if outcome == "opened":
                entry["result"] = "opened"

    def depth(pid: int) -> int:
        steps, current, seen = 0, pid, set()
        while current in parent and current not in seen and steps < 64:
            seen.add(current)
            current = parent[current]
            steps += 1
        return steps

    for item in execs:
        item["ppid"] = parent.get(item["pid"])
        item["depth"] = depth(item["pid"])
    return {
        "execs": execs,
        "connects": connects,
        "sensitive_opens": sorted(opened.values(), key=lambda e: (not e["decoy"], e["path"])),
        "truncated": truncated,
        "first_pid": first_pid,
    }


def describe(path: str, entry: list, change: str, sample_uid: int, owner_name) -> dict:
    kind, size, _mtime, mode, uid = entry
    item = {
        "path": path,
        "change": change,
        "kind": kind,
        "size": size,
        "mode": oct(mode),
        "owner": owner_name(uid),
        "by_sample": uid == sample_uid,
    }
    rule = classify(path)
    if rule:
        item["category"], item["severity"], item["label"] = rule
    if kind == "f" and mode & 0o111:
        item["executable"] = True
    if kind == "f" and mode & 0o6000:
        item["setid"] = True
    return item


def summarize_files(created, modified, deleted, before, after, sample_uid, login, owner_name) -> dict:
    """Split the changes into what matters (made by the sample, or touching a sensitive place, or
    outside the usual background churn) and a count of the rest."""
    notable = {"created": [], "modified": [], "deleted": []}
    other: dict[str, int] = {}
    truncated = 0
    for change, paths, source in (("created", created, after), ("modified", modified, after), ("deleted", deleted, before)):
        for path in paths:
            item = describe(path, source[path], change, sample_uid, owner_name)
            if item["by_sample"] or "category" in item or not is_noise(path, login):
                if len(notable[change]) < LIST_LIMIT:
                    notable[change].append(item)
                else:
                    truncated += 1
            else:
                prefix = "/".join(path.split("/")[:4]) or "/"
                other[prefix] = other.get(prefix, 0) + 1
    top = sorted(other.items(), key=lambda kv: -kv[1])[:15]
    return {**notable, "other_changes": {"count": sum(other.values()), "top": top}, "truncated": truncated}


# ---- guest only: these touch the system -----------------------------------------------------

def _owner_namer():
    import pwd

    cache: dict[int, str] = {}

    def name(uid: int) -> str:
        if uid not in cache:
            try:
                cache[uid] = pwd.getpwuid(uid).pw_name
            except KeyError:
                cache[uid] = str(uid)
        return cache[uid]

    return name


def scan_filesystem(roots=("/",) + EXTRA_ROOTS) -> dict:
    entries: dict[str, list] = {}
    stack = list(roots)
    while stack:
        top = stack.pop()
        try:
            iterator = os.scandir(top)
        except OSError:
            continue
        with iterator:
            for entry in iterator:
                path = entry.path
                if (top == "/" and path in SKIP_TOP) or path.startswith(OWN_PREFIXES):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                entries[path] = [kind_of(st.st_mode), st.st_size, st.st_mtime_ns, stat.S_IMODE(st.st_mode), st.st_uid]
                if stat.S_ISDIR(st.st_mode):
                    stack.append(path)
    return entries


def processes_of(uid: int) -> list[dict]:
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/status", encoding="utf-8", errors="replace") as f:
                status = f.read()
            owner = re.search(r"^Uid:\s+(\d+)", status, re.M)
            if not owner or int(owner.group(1)) != uid:
                continue
            ppid = re.search(r"^PPid:\s+(\d+)", status, re.M)
            comm = re.search(r"^Name:\s+(.*)$", status, re.M)
            with open(f"/proc/{name}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            found.append({
                "pid": int(name),
                "ppid": int(ppid.group(1)) if ppid else None,
                "cmd": (cmd or f"[{comm.group(1) if comm else '?'}]")[:400],
            })
        except OSError:
            continue
    return found


def listening() -> list[str]:
    try:
        out = subprocess.run(["ss", "-H", "-tulnp"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    lines = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 5:
            lines.append(" ".join([cols[0], cols[4]] + cols[6:]))
    return sorted(set(lines))


def modules() -> list[str]:
    try:
        with open("/proc/modules", encoding="utf-8") as f:
            return sorted(line.split()[0] for line in f if line.strip())
    except OSError:
        return []


def guest_ip() -> str | None:
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
    return found.group(1) if found else None


def _tail(path: str) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - OUTPUT_TAIL))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


_EXIT = re.compile(r"^(\d+)\s+\S+\s+\+\+\+ (?:exited with (\d+)|killed by (SIG[A-Z0-9]+))")


_LINUX_SIGNALS = {"SIGHUP": 1, "SIGINT": 2, "SIGQUIT": 3, "SIGILL": 4, "SIGTRAP": 5, "SIGABRT": 6, "SIGBUS": 7,
                  "SIGFPE": 8, "SIGKILL": 9, "SIGUSR1": 10, "SIGSEGV": 11, "SIGUSR2": 12, "SIGPIPE": 13,
                  "SIGALRM": 14, "SIGTERM": 15, "SIGXCPU": 24, "SIGXFSZ": 25, "SIGSYS": 31}


def exit_code_in_trace(lines, pid: int):
    """The exit code strace recorded for one process: a number, minus the signal number, or None."""
    for line in lines:
        found = _EXIT.match(line)
        if found and int(found.group(1)) == pid:
            if found.group(2) is not None:
                return int(found.group(2))
            return -_LINUX_SIGNALS.get(found.group(3), 0) or -1
    return None


def _child_of(pid: int):
    """The first process whose parent is pid, or None."""
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", encoding="ascii", errors="replace") as f:
                fields = f.read().rsplit(")", 1)[1].split()
        except (OSError, IndexError):
            continue
        if len(fields) > 1 and fields[1] == str(pid):
            return int(entry)
    return None


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return False


def _write_json(path: str, data) -> None:
    with open(path, "w", encoding="ascii") as f:
        json.dump(data, f, ensure_ascii=True)


def cmd_prepare(args) -> dict:
    import pwd

    os.makedirs(WORK, mode=0o700, exist_ok=True)
    try:
        pwd.getpwnam(UNTRUSTED)
    except KeyError:
        subprocess.run(["useradd", "--create-home", "--shell", "/bin/bash", UNTRUSTED], check=True)
    groups = subprocess.run(["id", "-nG", UNTRUSTED], capture_output=True, text=True).stdout.split()
    if set(groups) & {"sudo", "wheel", "admin", "root"}:
        raise SystemExit("the untrusted account must not be able to use sudo")
    user = pwd.getpwnam(UNTRUSTED)
    decoys = []
    for rel in DECOYS:
        path = os.path.join(HOME, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(DECOY_TEXT)
        os.chmod(path, 0o600)
        decoys.append(path)
    if args.sample:
        dest = os.path.join(HOME, "sample")
        os.makedirs(dest, exist_ok=True)
        if os.path.isdir(args.sample):
            shutil.copytree(args.sample, dest, symlinks=True, dirs_exist_ok=True)
            shutil.rmtree(args.sample, ignore_errors=True)
        else:
            name = os.path.basename(args.name or "sample") or "sample"
            shutil.copy2(args.sample, os.path.join(dest, name))
            os.unlink(args.sample)
    subprocess.run(["chown", "-R", f"{user.pw_uid}:{user.pw_gid}", HOME], check=True)
    _write_json(os.path.join(WORK, "decoys.json"), decoys)
    return {"decoys": len(decoys), "sample": bool(args.sample)}


def cmd_baseline(args) -> dict:
    import pwd

    entries = scan_filesystem()
    state = {
        "entries": entries,
        "users": sorted(p.pw_name for p in pwd.getpwall()),
        # ss loads the *_diag kernel modules the first time it runs, so it goes first.
        "listening": listening(),
        "modules": modules(),
        "guest_ip": guest_ip(),
    }
    _write_json(os.path.join(WORK, "baseline.json"), state)
    return {"files": len(entries), "guest_ip": state["guest_ip"]}


def cmd_run(args) -> dict:
    import pwd

    user = pwd.getpwnam(UNTRUSTED)
    with open(args.command_file, encoding="utf-8") as f:
        command = f.read()
    env = {
        "HOME": user.pw_dir,
        "USER": UNTRUSTED,
        "LOGNAME": UNTRUSTED,
        "SHELL": "/bin/bash",
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/games",
        "LANG": "C.UTF-8",
        "TERM": "dumb",
    }
    for item in args.env or []:
        name, _, value = item.partition("=")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            env[name] = value
    cwd = os.path.join(HOME, "sample") if os.path.isdir(os.path.join(HOME, "sample")) else HOME
    strace = shutil.which("strace")
    trace = os.path.join(WORK, "trace.log")
    if strace:
        argv = [strace, "-f", "-q", "-tt", "-s", "256", "-e", "trace=process,connect,openat",
                "-o", trace, "-u", UNTRUSTED, "/bin/bash", "-c", command]
    else:
        argv = [shutil.which("runuser") or "/usr/sbin/runuser", "-u", UNTRUSTED, "--", "/bin/bash", "-c", command]

    sampled: dict[int, dict] = {}
    stop = threading.Event()

    def sample() -> None:  # a second, rougher view of what ran; the only one without strace
        while not stop.is_set():
            for proc in processes_of(user.pw_uid):
                sampled.setdefault(proc["pid"], proc)
            stop.wait(0.25)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    started = time.time()
    with open(os.path.join(WORK, "stdout"), "wb") as out, open(os.path.join(WORK, "stderr"), "wb") as err:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                start_new_session=True)
        timed_out = False
        code = None
        main = None
        deadline = started + args.seconds
        # strace only ends when every program it follows has ended, including ones the command left
        # running in the background. So with strace the command counts as finished when its own
        # main process ends, and its exit code is read from the trace.
        while True:
            if proc.poll() is not None:
                break
            if strace:
                main = main or _child_of(proc.pid)
                if main is not None and not _alive(main):
                    break
            if time.time() >= deadline:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                break
            time.sleep(0.1)
    seconds = round(time.time() - started, 1)
    time.sleep(2)  # let anything it started in the background show itself
    still_running = processes_of(user.pw_uid)
    listening_after = listening()
    stop.set()
    for _ in range(20):  # now stop everything the account still runs, so the after-picture holds still
        if not processes_of(user.pw_uid):
            break
        subprocess.run(["pkill", "-KILL", "-u", UNTRUSTED], capture_output=True)
        time.sleep(0.25)
    try:
        finished = proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        finished = proc.wait()
    if timed_out:
        code = -int(signal.SIGKILL)
    elif strace and main is not None:
        with open(trace, encoding="utf-8", errors="replace") as f:
            code = exit_code_in_trace(f, main)
        if code is None:
            code = finished  # strace itself ends with its first program's exit code
    else:
        code = finished
    result = {
        "exit_code": code,
        "timed_out": timed_out,
        "seconds": seconds,
        "tracing": "strace" if strace else "sampling",
        "still_running": still_running,
        "listening_after": listening_after,
        "sampled": sorted(sampled.values(), key=lambda p: p["pid"])[:EXEC_LIMIT],
        "stdout": _tail(os.path.join(WORK, "stdout")),
        "stderr": _tail(os.path.join(WORK, "stderr")),
    }
    _write_json(os.path.join(WORK, "run.json"), result)
    return {"exit_code": code, "timed_out": timed_out, "seconds": seconds}


def cmd_collect(args) -> dict:
    import pwd

    with open(os.path.join(WORK, "baseline.json"), encoding="ascii") as f:
        base = json.load(f)
    with open(os.path.join(WORK, "run.json"), encoding="ascii") as f:
        run = json.load(f)
    with open(os.path.join(WORK, "decoys.json"), encoding="ascii") as f:
        decoys = json.load(f)
    after = scan_filesystem()
    created, modified, deleted = diff_manifests(base["entries"], after)
    uid = pwd.getpwnam(UNTRUSTED).pw_uid
    namer = _owner_namer()
    files = summarize_files(created, modified, deleted, base["entries"], after, uid, args.login, namer)
    hashed = 0
    for change in ("created", "modified"):
        for item in files[change]:
            wanted = item["kind"] == "f" and (item["by_sample"] or item.get("executable") or "category" in item)
            if wanted and hashed < HASH_LIMIT and item["size"] <= HASH_MAX_BYTES:
                try:
                    digest = hashlib.sha256()
                    with open(item["path"], "rb") as f:
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            digest.update(chunk)
                    item["sha256"] = digest.hexdigest()
                    hashed += 1
                except OSError:
                    pass
    trace_path = os.path.join(WORK, "trace.log")
    traced = {"execs": [], "connects": [], "sensitive_opens": [], "truncated": {}, "first_pid": None}
    if os.path.exists(trace_path):
        def lines():
            read = 0
            with open(trace_path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    read += len(line)
                    if read > TRACE_MAX_BYTES:
                        break
                    yield line
        traced = parse_trace(lines(), decoys)
    users_now = sorted(p.pw_name for p in pwd.getpwall())
    findings = {
        "version": 1,
        "guest_ip": base.get("guest_ip"),
        "untrusted_account": UNTRUSTED,
        "command": {k: run[k] for k in ("exit_code", "timed_out", "seconds", "tracing", "stdout", "stderr")},
        "files": files,
        "processes": {
            "execs": traced["execs"],
            "sampled": run.get("sampled", []),
            "still_running": run.get("still_running", []),
            "truncated": traced.get("truncated", {}),
        },
        "network_guest": traced["connects"],
        "sensitive_opens": traced["sensitive_opens"],
        "decoys": decoys,
        "listening_new": sorted(set(run.get("listening_after", [])) - set(base.get("listening", []))),
        "users_added": sorted(set(users_now) - set(base["users"])),
        "users_removed": sorted(set(base["users"]) - set(users_now)),
        "modules_added": sorted(set(modules()) - set(base["modules"])),
    }
    _write_json(args.out, findings)
    login = pwd.getpwnam(args.login)
    os.chown(args.out, login.pw_uid, login.pw_gid)
    os.chmod(args.out, 0o600)
    return {"created": len(files["created"]), "modified": len(files["modified"]), "deleted": len(files["deleted"])}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="observer.py")
    sub = parser.add_subparsers(dest="phase", required=True)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--login", required=True)
    prepare.add_argument("--sample")
    prepare.add_argument("--name")
    baseline = sub.add_parser("baseline")
    baseline.add_argument("--login", required=True)
    run = sub.add_parser("run")
    run.add_argument("--login", required=True)
    run.add_argument("--seconds", type=int, required=True)
    run.add_argument("--command-file", required=True)
    run.add_argument("--env", action="append")
    collect = sub.add_parser("collect")
    collect.add_argument("--login", required=True)
    collect.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("observer.py must run as root", file=sys.stderr)
        return 2
    handler = {"prepare": cmd_prepare, "baseline": cmd_baseline, "run": cmd_run, "collect": cmd_collect}[args.phase]
    print(json.dumps(handler(args)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
