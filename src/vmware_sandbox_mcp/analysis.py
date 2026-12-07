"""Behavior reports: run something untrusted in a throwaway sandbox and report what it did.

The work inside the sandbox is done by observer.py, as root, while the thing under test
runs as an account without sudo. This side runs the steps, adds what only the host can see
(the web proxy's record of every request), turns the findings into red flags and writes
the report into the transfer folder.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

OBSERVER = Path(__file__).with_name("observer.py")
OBSERVER_DIR = "/root/.sbx-observer"
NETWORKS = ("none", "web")
MIN_SECONDS, MAX_SECONDS = 10, 1800
FINDINGS_MAX_BYTES = 64 * 1024 * 1024
REPORT_TEXT_LIMIT = 30_000
EVIDENCE_SHOWN = 20
SEVERITIES = ("high", "medium", "info")
_TEMP = re.compile(r"^/(tmp|var/tmp|dev/shm)/")
_SYSTEM = re.compile(r"^/(etc|usr|bin|sbin|lib|lib32|lib64|libx32|boot|opt|root|srv)/")
_PRIVILEGE_TOOLS = {"sudo", "su", "pkexec", "doas", "passwd", "chsh", "newgrp", "runuser", "setpriv"}
_LOOPBACK = re.compile(r"^(127\.|::1$|::ffff:127\.|0\.0\.0\.0$|::$)")  # this machine itself


# ---- red flags --------------------------------------------------------------------------------

def _program_of(command: str) -> str:
    first = command.split(" ", 1)[0] if command else ""
    return PurePosixPath(first).name


def build_flags(findings: dict, web_events: list[dict], network: str, proxy: tuple[str | None, int] = (None, 0)) -> list[dict]:
    """Turn findings into a short list of what deserves attention, most serious first."""
    flags: list[dict] = []

    def add(severity: str, title: str, evidence: list[str], detail: str = "") -> None:
        unique = list(dict.fromkeys(evidence))
        flags.append({
            "severity": severity,
            "title": title,
            "detail": detail,
            "evidence": unique[:EVIDENCE_SHOWN],
            "more": max(0, len(unique) - EVIDENCE_SHOWN),
        })

    files = findings.get("files", {})
    created = files.get("created", [])
    modified = files.get("modified", [])
    deleted = files.get("deleted", [])
    changes = created + modified + deleted
    processes = findings.get("processes", {})
    execs = processes.get("execs", [])
    sampled = processes.get("sampled", [])

    by_label: dict[tuple[str, str], list[str]] = {}
    for item in changes:
        if "label" in item:
            by_label.setdefault((item["severity"], item["label"]), []).append(f"{item['change']} {item['path']}")
    for (severity, label), evidence in by_label.items():
        add(severity, label, evidence)

    setid = [i["path"] for i in created + modified if i.get("setid")]
    if setid:
        add("high", "Created a program that runs with raised privileges (set-user-ID)", setid)

    new_programs = [i for i in created if i.get("executable") and i.get("by_sample")]
    hidden = [i["path"] for i in new_programs if _TEMP.search(i["path"]) or "/." in i["path"]]
    if hidden:
        add("high", "Dropped programs in temporary or hidden places", hidden)
    visible = [i["path"] for i in new_programs if i["path"] not in hidden]
    if visible:
        add("info", f"Created {len(visible)} program file(s)", visible)

    created_paths = {i["path"] for i in created}
    ran = [(e["path"], f"{e['path']}  <-  {e.get('argv', '')}") for e in execs if e.get("path") in created_paths]
    ran += [(p["cmd"].split(" ", 1)[0], p["cmd"]) for p in sampled if p.get("cmd", "").split(" ", 1)[0] in created_paths]
    ran_hidden = [text for path, text in ran if _TEMP.search(path) or "/." in path]
    if ran_hidden:
        add("high", "Ran a program it had just written or downloaded, from a temporary or hidden place", ran_hidden)
    ran_visible = [text for path, text in ran if text not in ran_hidden]
    if ran_visible:
        add("info", "Ran a program it had just written (normal for builds and installers)", ran_visible)

    listening_new = findings.get("listening_new", [])
    if listening_new:
        add("high", "Opened a network port and waited for connections", listening_new)

    still = processes.get("still_running", [])
    if still:
        add("medium", "Left programs running after the command finished", [p["cmd"] for p in still],
            "They were stopped when the run ended. On a real computer they would have kept running.")

    # sudo, su and the like read their own configuration as root; that is not the sample reading it.
    privileged_pids = {e.get("pid") for e in execs if PurePosixPath(e.get("path", "")).name in _PRIVILEGE_TOOLS}
    opens = [o for o in findings.get("sensitive_opens", []) if o.get("decoy") or o.get("pid") not in privileged_pids]
    decoy_reads = [o["path"] for o in opens if o.get("decoy") and o.get("result") == "opened"]
    if decoy_reads:
        add("high", "Read decoy secret files (SSH keys, cloud, browser or registry credentials)", decoy_reads,
            "These files were planted as bait and contain nothing real. Reading them is what credential stealers do.")
    other_opens = [f"{o['path']} ({o['result']})" for o in opens if not o.get("decoy")]
    if other_opens:
        add("medium", "Tried to read other sensitive files", other_opens)

    privilege = [e.get("argv") or e["path"] for e in execs if PurePosixPath(e.get("path", "")).name in _PRIVILEGE_TOOLS]
    privilege += [p["cmd"] for p in sampled if _program_of(p.get("cmd", "")) in _PRIVILEGE_TOOLS]
    if privilege:
        add("medium", "Tried to become root or another user", privilege)

    if findings.get("users_added"):
        add("high", "Created user accounts", findings["users_added"])
    if findings.get("modules_added"):
        add("high", "Loaded kernel modules", findings["modules_added"])

    untracked = [i for i in changes if not i.get("by_sample") and "label" not in i]
    system = [f"{i['change']} {i['path']}" for i in untracked if _SYSTEM.search(i["path"])]
    if system:
        add("high", "System files changed, which needs root: the sample may have broken out of its account", system,
            "This can also be the system itself (an update, a service). Check the paths.")
    elsewhere = [f"{i['change']} {i['path']}" for i in untracked if not _SYSTEM.search(i["path"])]
    if elsewhere:
        add("info", "Other changes on the system, probably the system's own activity", elsewhere)

    if network == "web":
        refused: dict[str, list[str]] = {}
        allowed: list[str] = []
        for event in web_events:
            target = f"{event.get('method', '?')} {event.get('target', '?')}"
            if event.get("ok"):
                allowed.append(f"{target} -> {event.get('address', '?')}")
                continue
            error = str(event.get("error", ""))
            if "public internet address" in error:
                key = "Tried to reach your local network or a private address (blocked)"
            elif "not on the list" in error or "numeric addresses" in error:
                key = "Tried to reach sites that are not on the allowed list (blocked)"
            elif "is not allowed" in error:
                key = "Tried to use a port other than web ports (blocked)"
            else:
                key = "Web requests that failed"
            refused.setdefault(key, []).append(f"{target}: {error}")
        for title, evidence in refused.items():
            add("info" if title == "Web requests that failed" else "medium", title, evidence)
        if allowed:
            hosts = sorted({e.get("target", "?") for e in web_events if e.get("ok")})
            add("info", f"Contacted {len(hosts)} site(s) on the internet", allowed)

    proxy_host, proxy_port = proxy
    direct = []
    for c in findings.get("network_guest", []):
        address = c.get("address") or ""
        if _LOOPBACK.search(address) or (address == proxy_host and c.get("port") == proxy_port):
            continue
        direct.append(f"{address}:{c.get('port')} ({c.get('result')})")
    if direct:
        if network == "web":
            add("medium", "Tried to connect directly, around the proxy (there is no route, so it failed)", direct)
        else:
            add("info", "Tried to use the network (the sandbox had none)", direct)

    command = findings.get("command", {})
    if command.get("timed_out"):
        add("info", "Was still running when the time limit was reached", [f"after {command.get('seconds')} s"])
    elif command.get("exit_code") not in (0, None):
        add("info", f"Exited with code {command.get('exit_code')}", [])

    order = {severity: n for n, severity in enumerate(SEVERITIES)}
    return sorted(flags, key=lambda f: order[f["severity"]])


# ---- the proxy's record --------------------------------------------------------------------

def web_events(audit_path: Path | None, client: str | None, start: float, end: float) -> list[dict]:
    """The proxy's entries for this sandbox's address during the run. The proxy runs on the
    host, so code in the sandbox cannot hide or fake these."""
    if not audit_path or not client:
        return []
    try:
        lines = Path(audit_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    found = []
    for line in lines[-200_000:]:
        if '"event": "web"' not in line:
            continue
        try:
            event = json.loads(line)
            when = datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, KeyError, TypeError):
            continue
        if event.get("client") == client and start - 2 <= when <= end + 5:
            found.append(event)
    return found


# ---- the report -------------------------------------------------------------------------------

def _code(text: object, limit: int = 300) -> str:
    value = str(text).replace("`", "'").replace("\r", "").replace("\n", "\\n")
    if len(value) > limit:
        value = value[:limit] + "..."
    return f"`{value}`" if value else "``"


def _cell(text: object, limit: int = 200) -> str:
    return _code(text, limit).replace("|", "\\|")


def _fence(text: str) -> str:
    body = (text or "").replace("~~~", "~ ~ ~").rstrip()
    return f"~~~\n{body}\n~~~" if body else "_(nothing)_"


LIMITS = """- **What was seen, not a verdict.** A program can notice it is in a virtual machine, wait longer than the time limit, or only act on certain dates or machines, and then do nothing here. A clean report does not prove something is safe.
- **The sample ran as an account without sudo.** If it broke out of that account, everything recorded inside the sandbox could have been changed. The network part comes from the proxy on your computer and cannot be faked from the sandbox.
- **Only one run.** Different input, a different time, or network access can change what it does.
- **Decoy secrets** are fake files planted in the sample's home. Reading them is recorded; what is done with them afterwards is not, except where it shows up in the network record.
- **HTTPS content is not visible**, only which sites were contacted."""


def render_markdown(meta: dict, findings: dict, flags: list[dict], events: list[dict]) -> str:
    out: list[str] = []
    command = findings.get("command", {})
    counts = {severity: sum(1 for f in flags if f["severity"] == severity) for severity in SEVERITIES}
    tracing = command.get("tracing")
    out.append("# Behavior report\n")
    out.append(f"- **What was run:** {_code(meta['command'], 600)}, as an account without sudo, in a throwaway sandbox")
    out.append(f"- **Sample:** {_code(meta['host_path']) if meta.get('host_path') else 'none'}")
    out.append(f"- **Network:** {meta['network']}{' (every request recorded by the proxy)' if meta['network'] == 'web' else ' (no network at all)'}")
    out.append(f"- **Image:** {_code(meta.get('image'))}  **Time limit:** {meta['timeout_seconds']} s  "
               f"**Ran for:** {command.get('seconds')} s  **Exit code:** {command.get('exit_code')}"
               f"{'  **(stopped at the time limit)**' if command.get('timed_out') else ''}")
    out.append("- **Programs:** " + ("traced (every program started is recorded)" if tracing == "strace"
                                    else "sampled four times a second (short-lived programs can be missing)"))
    out.append(f"- **When:** {meta['started']} UTC  **Sandbox:** {meta['sandbox_id']} ({'kept' if meta.get('kept') else 'destroyed'})")
    for note in meta.get("notes", []):
        out.append(f"- **Note:** {note}")
    out.append("\n> This shows what the sample did during this one run. It is not a verdict: see *Limits* at the end.\n")

    out.append("## Summary\n")
    out.append("| High | Medium | Info |\n|---|---|---|")
    out.append(f"| {counts['high']} | {counts['medium']} | {counts['info']} |\n")
    out.append("## Findings\n")
    if not flags:
        out.append("Nothing notable was seen.\n")
    for flag in flags:
        out.append(f"### [{flag['severity'].upper()}] {flag['title']}\n")
        if flag.get("detail"):
            out.append(flag["detail"] + "\n")
        for item in flag["evidence"]:
            out.append(f"- {_code(item)}")
        if flag.get("more"):
            out.append(f"- ... and {flag['more']} more (see findings.json)")
        out.append("")

    out.append("## Network\n")
    if meta["network"] == "web":
        if events:
            out.append("| Time (UTC) | Request | Address | Result |\n|---|---|---|---|")
            for e in events[:300]:
                result = "allowed" if e.get("ok") else f"refused: {e.get('error', '')}"
                out.append(f"| {e.get('time', '')[11:19]} | {_cell(str(e.get('method', '')) + ' ' + str(e.get('target', '')))} "
                           f"| {_cell(e.get('address', ''))} | {_cell(result)} |")
            if len(events) > 300:
                out.append(f"\n... and {len(events) - 300} more requests (see findings.json).")
        else:
            out.append("No web requests.")
    else:
        out.append("The sandbox had no network.")
    connects = findings.get("network_guest", [])
    if connects:
        out.append("\nConnection attempts seen inside the sandbox:\n")
        for c in connects[:100]:
            out.append(f"- {_code(str(c.get('address')) + ':' + str(c.get('port')))} {c.get('result')} (process {c.get('pid')})")
    out.append("")

    out.append("## Programs started\n")
    processes = findings.get("processes", {})
    if processes.get("execs"):
        for e in processes["execs"][:250]:
            out.append(f"{'  ' * min(e.get('depth', 0), 12)}- {_code(e.get('argv') or e.get('path'), 240)}")
        if len(processes["execs"]) > 250:
            out.append(f"\n... and {len(processes['execs']) - 250} more (see findings.json).")
    elif processes.get("sampled"):
        for p in processes["sampled"][:250]:
            out.append(f"- {_code(p.get('cmd'), 240)}")
    else:
        out.append("None recorded.")
    if processes.get("still_running"):
        out.append("\nStill running when the command ended (then stopped):\n")
        for p in processes["still_running"]:
            out.append(f"- {_code(p.get('cmd'))}")
    out.append("")

    files = findings.get("files", {})
    out.append("## Files\n")
    for change in ("created", "modified", "deleted"):
        items = files.get(change, [])
        if not items:
            continue
        out.append(f"### {change.capitalize()} ({len(items)})\n")
        out.append("| Path | By the sample | Size | Mode | SHA-256 |\n|---|---|---|---|---|")
        for i in items[:400]:
            mark = (" **" + i["label"] + "**") if "label" in i else ""
            out.append(f"| {_cell(i['path'])}{mark} | {'yes' if i.get('by_sample') else i.get('owner', '')} | {i.get('size', '')} "
                       f"| {i.get('mode', '')} | {_cell((i.get('sha256') or '')[:16])} |")
        if len(items) > 400:
            out.append(f"\n... and {len(items) - 400} more (see findings.json).")
        out.append("")
    other = files.get("other_changes", {})
    if other.get("count"):
        top = ", ".join(f"{_code(prefix)} ({n})" for prefix, n in other.get("top", []))
        out.append(f"Also {other['count']} change(s) by the system itself, not listed: {top}\n")

    opens = findings.get("sensitive_opens", [])
    if opens:
        out.append("## Secret files opened\n")
        for o in opens:
            out.append(f"- {_code(o['path'])} {'(decoy) ' if o.get('decoy') else ''}{o.get('result')}, {o.get('count')} time(s)")
        out.append("")

    out.append("## Output\n")
    out.append("Standard output (last part):\n")
    out.append(_fence(command.get("stdout", "")))
    out.append("\nStandard error (last part):\n")
    out.append(_fence(command.get("stderr", "")))
    out.append("\n## Limits\n")
    out.append(LIMITS)
    return "\n".join(out) + "\n"


# ---- running it -------------------------------------------------------------------------------

def run_analysis(
    manager,
    command: str,
    host_path: str | None = None,
    network: str = "none",
    timeout_seconds: int = 120,
    image: str | None = None,
    keep_sandbox: bool = False,
) -> dict[str, Any]:
    from .manager import SandboxError
    from .vmrun import VmrunError

    if not isinstance(command, str) or not command.strip():
        raise SandboxError("command is empty: say what to run, for example: bash install.sh")
    if network not in NETWORKS:
        raise SandboxError("network must be 'none' or 'web' for an analysis; 'nat' would let traffic go around the record.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not MIN_SECONDS <= timeout_seconds <= MAX_SECONDS:
        raise SandboxError(f"timeout_seconds must be from {MIN_SECONDS} to {MAX_SECONDS}.")
    source = None
    if host_path:
        source = manager._host_path(host_path)
        if not source.exists():
            raise SandboxError(f"Nothing at {host_path!r} in the transfer folder.")

    config = manager.config
    started = datetime.now(timezone.utc)
    sandbox_id = manager.create(network, image=image)
    vmx = manager._vmx(sandbox_id)
    record = manager._store.all().get(sandbox_id, {})
    env = manager._proxy_env(record)
    notes: list[str] = []
    token = secrets.token_hex(6)
    login = shlex.quote(config.guest_user)
    observer = f"sudo -n python3 {OBSERVER_DIR}/observer.py"

    def guest(text: str, seconds: int, what: str, with_env: bool = False):
        result = manager._guest_exec(vmx, text, seconds, env if with_env else None)
        if result.exit_code != 0:
            detail = (result.stderr.strip() or result.stdout.strip()).splitlines()[-3:]
            raise SandboxError(f"The analysis could not {what}: {' / '.join(detail) or f'exit code {result.exit_code}'}")
        return result

    try:
        check = manager._guest_exec(
            vmx,
            "sudo -n true 2>/dev/null && echo sudo-ok; command -v python3 >/dev/null && echo python-ok; "
            "command -v strace >/dev/null && echo strace-ok; true",
            60,
        )
        seen = check.stdout.split()
        if "sudo-ok" not in seen:
            raise SandboxError(
                "This image has no passwordless sudo, which the analysis needs to watch from outside the sample's "
                "account. Run scripts/prepare-base-vm.sh in the base VM, or choose an image that has it."
            )
        if "python-ok" not in seen:
            raise SandboxError("This image has no python3, which the analysis needs.")
        if "strace-ok" not in seen:
            if network == "web":
                installed = manager._guest_exec(
                    vmx, "sudo -n -E apt-get install -y -qq strace >/dev/null 2>&1 && command -v strace", 300, env
                )
                notes.append(
                    "strace was not in the image and was installed for this analysis."
                    if installed.exit_code == 0
                    else "strace is not in the image and could not be installed, so programs were sampled instead of traced."
                )
            else:
                notes.append(
                    "strace is not in the image, so programs were sampled instead of traced and short-lived ones "
                    "can be missing. Run the current prepare-base-vm.sh in the base VM and take a new snapshot to fix this."
                )

        with tempfile.TemporaryDirectory(prefix="vmsandbox-analyze-") as tmp:
            command_file = Path(tmp) / "command.sh"
            command_file.write_bytes(command.replace("\r\n", "\n").encode("utf-8"))
            manager._vmrun.copy_to_guest(vmx, OBSERVER, f"/tmp/.sbx-observer-{token}.py")
            manager._vmrun.copy_to_guest(vmx, command_file, f"/tmp/.sbx-command-{token}")
        guest(
            f"sudo -n install -d -m 700 {OBSERVER_DIR} && "
            f"sudo -n install -m 600 /tmp/.sbx-observer-{token}.py {OBSERVER_DIR}/observer.py && "
            f"sudo -n install -m 600 /tmp/.sbx-command-{token} {OBSERVER_DIR}/command.sh && "
            f"rm -f /tmp/.sbx-observer-{token}.py /tmp/.sbx-command-{token}",
            60,
            "install its observer",
        )
        prepare = f"{observer} prepare --login {login}"
        if source is not None:
            staged = f"/tmp/.sbx-sample-{token}"
            manager.copy_in(sandbox_id, host_path, staged)
            prepare += f" --sample {staged} --name {shlex.quote(source.name)}"
        guest(prepare, 300, "prepare the sample's account")
        baseline = guest(f"{observer} baseline --login {login}", 900, "record the system before the run")
        try:
            guest_ip = json.loads(baseline.stdout.strip().splitlines()[-1]).get("guest_ip")
        except (ValueError, IndexError, AttributeError):
            guest_ip = None
        env_args = "".join(f" --env {shlex.quote(f'{name}={value}')}" for name, value in env.items())
        run_started = manager._clock()
        guest(
            f"{observer} run --login {login} --seconds {timeout_seconds} --command-file {OBSERVER_DIR}/command.sh{env_args}",
            timeout_seconds + 180,
            "run the command",
        )
        run_ended = manager._clock()
        out = f"/tmp/.sbx-findings-{token}.json"
        guest(f"{observer} collect --login {login} --out {out}", 900, "record the system after the run")
        with tempfile.TemporaryDirectory(prefix="vmsandbox-analyze-") as tmp:
            local = Path(tmp) / "findings.json"
            manager._vmrun.copy_from_guest(vmx, out, local)
            if local.stat().st_size > FINDINGS_MAX_BYTES:
                raise SandboxError("The analysis produced too much to report.")
            findings = json.loads(local.read_text(encoding="ascii"))
        manager._vmrun.delete_guest_file(vmx, out)
    except SandboxError:
        raise
    except (VmrunError, OSError, ValueError) as exc:
        raise SandboxError(f"The analysis failed: {exc}") from exc
    finally:
        if not keep_sandbox:
            try:
                manager.destroy(sandbox_id)
            except SandboxError:
                pass

    events = web_events(manager.audit_path, guest_ip, run_started, run_ended) if network == "web" else []
    flags = build_flags(findings, events, network, (config.web_proxy_host, config.web_proxy_port))
    meta = {
        "command": command,
        "host_path": host_path,
        "network": network,
        "image": image or config.snapshot,
        "timeout_seconds": timeout_seconds,
        "started": started.strftime("%Y-%m-%d %H:%M:%S"),
        "sandbox_id": sandbox_id,
        "kept": keep_sandbox,
        "notes": notes,
    }
    folder_name = f"reports/analysis-{started.strftime('%Y%m%d-%H%M%S')}-{sandbox_id}"
    folder = manager._host_path(folder_name)
    folder.mkdir(parents=True, exist_ok=True)
    markdown = render_markdown(meta, findings, flags, events)
    (folder / "report.md").write_text(markdown, encoding="utf-8", errors="replace")
    with open(folder / "findings.json", "w", encoding="ascii") as f:
        json.dump({"meta": meta, "flags": flags, "web": events, "findings": findings}, f, indent=1, ensure_ascii=True)

    counts = {severity: sum(1 for flag in flags if flag["severity"] == severity) for severity in SEVERITIES}
    text = markdown if len(markdown) <= REPORT_TEXT_LIMIT else markdown[:REPORT_TEXT_LIMIT] + "\n\n[cut here: the full report is in report.md]"
    return {
        "summary": f"{counts['high']} high, {counts['medium']} medium, {counts['info']} info",
        "flags": [{"severity": f["severity"], "title": f["title"], "evidence": f["evidence"][:5]} for f in flags],
        "exit_code": findings.get("command", {}).get("exit_code"),
        "timed_out": findings.get("command", {}).get("timed_out"),
        "seconds": findings.get("command", {}).get("seconds"),
        "tracing": findings.get("command", {}).get("tracing"),
        "report_folder": folder_name,
        "report_path": str(folder / "report.md"),
        "sandbox_id": sandbox_id if keep_sandbox else None,
        "notes": notes,
        "report_markdown": text,
    }
