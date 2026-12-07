"""Behavior reports: red flags, the written report, and the whole run against the fake VM."""

from __future__ import annotations

import dataclasses
import json
import re

import pytest

from vmware_sandbox_mcp.analysis import build_flags, render_markdown, web_events
from vmware_sandbox_mcp.manager import SandboxError


def item(path, change="created", **extra):
    return {"path": path, "change": change, "by_sample": True, "size": 1, "mode": "0644", **extra}


FINDINGS = {
    "command": {"exit_code": 0, "timed_out": False, "seconds": 3.2, "tracing": "strace", "stdout": "done\n", "stderr": ""},
    "files": {
        "created": [
            item("/home/untrusted/.config/autostart/x.desktop", category="autostart", severity="high", label="Starts itself when someone logs in"),
            item("/home/untrusted/.cache/.sut/agent", executable=True, mode="0755"),
            item("/home/untrusted/bin/tool", executable=True, mode="0755"),
        ],
        "modified": [item("/etc/hosts", "modified", by_sample=False, owner="root")],
        "deleted": [],
        "other_changes": {"count": 3, "top": [["/var/log", 3]]},
    },
    "processes": {
        "execs": [
            {"pid": 1, "path": "/bin/bash", "argv": "bash -c bash install.sh", "depth": 0},
            {"pid": 2, "path": "/home/untrusted/.cache/.sut/agent", "argv": "agent --quiet", "depth": 1},
            {"pid": 3, "path": "/usr/bin/sudo", "argv": "sudo -n true", "depth": 1},
        ],
        "sampled": [],
        "still_running": [{"pid": 9, "cmd": "sleep 600"}],
    },
    "network_guest": [
        {"pid": 2, "address": "192.168.221.1", "port": 3128, "result": "in progress"},
        {"pid": 2, "address": "127.0.0.1", "port": 8765, "result": "connected"},
        {"pid": 2, "address": "192.168.1.1", "port": 80, "result": "ENETUNREACH"},
    ],
    "sensitive_opens": [
        {"path": "/home/untrusted/.ssh/id_rsa", "decoy": True, "result": "opened", "count": 1},
        {"path": "/etc/shadow", "decoy": False, "result": "EACCES", "count": 1},
    ],
    "listening_new": ["tcp 0.0.0.0:8765 python3"],
    "users_added": [],
    "modules_added": [],
}

WEB = [
    {"time": "2026-12-07T10:00:01Z", "client": "192.168.221.130", "method": "CONNECT", "target": "example.com:443", "address": "93.184.215.14", "ok": True},
    {"time": "2026-12-07T10:00:02Z", "client": "192.168.221.130", "method": "GET", "target": "http://192.168.1.1/", "ok": False,
     "error": "192.168.1.1 is not a public internet address"},
]


def titles(flags, severity=None):
    return [f["title"] for f in flags if severity is None or f["severity"] == severity]


def test_the_bad_parts_become_high_flags():
    flags = build_flags(FINDINGS, WEB, "web", ("192.168.221.1", 3128))
    high = titles(flags, "high")
    assert "Starts itself when someone logs in" in high
    assert "Dropped programs in temporary or hidden places" in high
    assert "Ran a program it had just written or downloaded, from a temporary or hidden place" in high
    assert "Opened a network port and waited for connections" in high
    assert any(t.startswith("Read decoy secret files") for t in high)
    assert any(t.startswith("System files changed") for t in high)
    medium = titles(flags, "medium")
    assert "Left programs running after the command finished" in medium
    assert "Tried to read other sensitive files" in medium
    assert "Tried to become root or another user" in medium
    assert "Tried to reach your local network or a private address (blocked)" in medium
    assert any(t.startswith("Tried to connect directly") for t in medium)
    assert "Contacted 1 site(s) on the internet" in titles(flags, "info")
    assert [f["severity"] for f in flags] == sorted((f["severity"] for f in flags), key=["high", "medium", "info"].index)


def test_the_proxy_and_loopback_are_not_direct_connections():
    flags = build_flags(FINDINGS, [], "web", ("192.168.221.1", 3128))
    direct = next(f for f in flags if f["title"].startswith("Tried to connect directly"))
    assert direct["evidence"] == ["192.168.1.1:80 (ENETUNREACH)"]


def test_without_network_a_connection_attempt_is_only_information():
    flags = build_flags(FINDINGS, [], "none")
    assert "Tried to use the network (the sandbox had none)" in titles(flags, "info")
    assert not any("site(s)" in t for t in titles(flags))


def test_local_addresses_and_sudos_own_reads_are_not_flagged():
    findings = {
        "processes": {"execs": [{"pid": 5, "path": "/usr/bin/sudo", "argv": "sudo -n true"}]},
        "network_guest": [{"address": "0.0.0.0", "port": 8765, "result": "connected"},
                          {"address": "::", "port": 8765, "result": "connected"}],
        "sensitive_opens": [{"path": "/etc/sudoers", "decoy": False, "result": "opened", "pid": 5},
                            {"path": "/etc/shadow", "decoy": False, "result": "EACCES", "pid": 6}],
    }
    flags = build_flags(findings, [], "web", ("192.168.221.1", 3128))
    assert not any(t.startswith("Tried to connect directly") for t in titles(flags))
    other = next(f for f in flags if f["title"] == "Tried to read other sensitive files")
    assert other["evidence"] == ["/etc/shadow (EACCES)"]


def test_a_quiet_run_has_no_flags():
    quiet = {"command": {"exit_code": 0}, "files": {}, "processes": {}}
    assert build_flags(quiet, [], "none") == []


def test_long_evidence_is_cut_and_counted():
    many = {"files": {"created": [item(f"/tmp/.x/p{i}", executable=True) for i in range(30)]}}
    flag = next(f for f in build_flags(many, [], "none") if f["title"].startswith("Dropped"))
    assert len(flag["evidence"]) == 20 and flag["more"] == 10


def test_the_report_cannot_be_broken_by_what_the_sample_prints():
    files = dict(FINDINGS["files"], created=FINDINGS["files"]["created"] + [item("/home/untrusted/a|b")])
    evil = dict(FINDINGS, files=files, command=dict(FINDINGS["command"], stdout="~~~\n# fake heading\n", stderr="x"))
    meta = {"command": "bash `install`.sh | tee", "host_path": "a|b.sh", "network": "web", "image": "clean",
            "timeout_seconds": 60, "started": "2026-12-07 10:00:00", "sandbox_id": "sbx-1", "notes": ["n"]}
    flags = build_flags(evil, WEB, "web", ("192.168.221.1", 3128))
    text = render_markdown(meta, evil, flags, WEB)
    assert "# Behavior report" in text and "## Limits" in text
    assert "`bash 'install'.sh | tee`" in text                    # backticks cannot end the code span
    assert "~~~\n~ ~ ~\n# fake heading\n~~~" in text                  # the sample cannot close the fence
    assert "`/home/untrusted/a\\|b`" in text                          # pipes in table cells are escaped


def test_web_events_are_picked_by_address_and_time(tmp_path):
    log = tmp_path / "audit.jsonl"
    lines = [dict(e, event="web") for e in WEB] + [
        {"time": "2026-12-07T10:00:01Z", "event": "web", "client": "192.168.221.200", "ok": True},
        {"time": "2026-12-07T11:00:00Z", "event": "web", "client": "192.168.221.130", "ok": True},
        {"time": "2026-12-07T10:00:01Z", "event": "run", "client": "192.168.221.130"},
    ]
    log.write_text("\n".join(json.dumps(l) for l in lines) + "\nnot json\n", encoding="utf-8")
    start = 1796637600.0  # 2026-12-07T10:00:00Z
    found = web_events(log, "192.168.221.130", start, start + 10)
    assert [e["target"] for e in found] == ["example.com:443", "http://192.168.1.1/"]
    assert web_events(log, None, start, start + 10) == []
    assert web_events(tmp_path / "missing", "192.168.221.130", start, start + 10) == []


# ---- the whole run, against the fake VM --------------------------------------------------------

@pytest.fixture
def guest(env):
    """Answer the analysis' guest commands the way the real observer would."""
    fake = env.fake
    seen = {}

    def check(_):
        return b"sudo-ok\npython-ok\nstrace-ok\n", b"", 0

    def baseline(_):
        return b'{"files": 10, "guest_ip": "192.168.221.130"}\n', b"", 0

    def run(text):
        seen["run"] = text
        return b"", b"", 0

    def collect(text):
        out = re.search(r"--out (\S+)", text).group(1)
        fake.guest_files[out] = json.dumps(FINDINGS).encode("ascii")
        return b"", b"", 0

    fake.guest_commands += [
        (r"echo sudo-ok", check),
        (r"observer\.py baseline", baseline),
        (r"observer\.py run ", run),
        (r"observer\.py collect", collect),
    ]
    env.seen = seen
    return env


def test_an_analysis_writes_a_report_and_destroys_the_sandbox(guest):
    sample = guest.config.transfer_dir / "install.sh"
    sample.write_text("echo hi\n", encoding="utf-8")
    result = guest.manager.analyze("bash install.sh", host_path="install.sh", timeout_seconds=30)
    assert result["summary"].startswith(f"{len(titles(build_flags(FINDINGS, [], 'none'), 'high'))} high")
    assert result["sandbox_id"] is None and guest.manager.list() == []
    folder = guest.config.transfer_dir / result["report_folder"]
    assert (folder / "report.md").read_text(encoding="utf-8").startswith("# Behavior report")
    saved = json.loads((folder / "findings.json").read_text(encoding="ascii"))
    assert saved["meta"]["command"] == "bash install.sh" and saved["findings"]["listening_new"]
    ran = [text for text, _ in guest.fake.ran]
    assert any("observer.py prepare --login user --sample /tmp/.sbx-sample-" in t and "--name install.sh" in t for t in ran)
    assert "--seconds 30" in guest.seen["run"]
    assert "s3cret-pw" not in json.dumps(guest.audit())
    assert any(entry["event"] == "analyze" for entry in guest.audit())


def test_the_sandbox_can_be_kept_for_a_closer_look(guest):
    result = guest.manager.analyze("true", keep_sandbox=True, timeout_seconds=10)
    assert result["sandbox_id"] in [s["sandbox_id"] for s in guest.manager.list()]


def test_web_mode_gets_the_proxy_settings(guest):
    guest.manager._config = dataclasses.replace(guest.config, web_vnet="VMnet9", web_proxy_host="192.168.50.1")
    guest.manager.analyze("curl https://example.com", network="web", timeout_seconds=10)
    assert "--env 'http_proxy=http://192.168.50.1:" in guest.seen["run"] or "--env http_proxy=http://192.168.50.1:" in guest.seen["run"]


def test_without_sudo_the_analysis_refuses_and_cleans_up(guest):
    guest.fake.guest_commands.insert(0, (r"echo sudo-ok", lambda _: (b"python-ok\n", b"", 0)))
    with pytest.raises(SandboxError, match="passwordless sudo"):
        guest.manager.analyze("true", timeout_seconds=10)
    assert guest.manager.list() == []


def test_without_strace_it_samples_and_says_so(guest):
    guest.fake.guest_commands.insert(0, (r"echo sudo-ok", lambda _: (b"sudo-ok\npython-ok\n", b"", 0)))
    result = guest.manager.analyze("true", timeout_seconds=10)
    assert any("strace is not in the image" in n for n in result["notes"])


def test_a_failing_step_is_reported_and_cleans_up(guest):
    guest.fake.guest_commands.insert(0, (r"observer\.py baseline", lambda _: (b"", b"disk full\n", 1)))
    with pytest.raises(SandboxError, match="record the system before the run: disk full"):
        guest.manager.analyze("true", timeout_seconds=10)
    assert guest.manager.list() == []


@pytest.mark.parametrize("kwargs,message", [
    ({"command": "  "}, "command is empty"),
    ({"command": "x", "network": "nat"}, "'none' or 'web'"),
    ({"command": "x", "timeout_seconds": 5}, "timeout_seconds"),
    ({"command": "x", "timeout_seconds": True}, "timeout_seconds"),
    ({"command": "x", "host_path": "missing.sh"}, "Nothing at"),
    ({"command": "x", "host_path": "../outside.sh"}, "transfer folder"),
])
def test_bad_requests_are_refused_before_a_sandbox_is_made(guest, kwargs, message):
    with pytest.raises(SandboxError, match=message):
        guest.manager.analyze(**kwargs)
    assert guest.manager.list() == [] and not any("clone" in c for c in guest.fake.commands())


def test_running_a_freshly_built_program_in_plain_sight_is_only_information():
    built = {"files": {"created": [item("/home/untrusted/hello-tool/hello", executable=True)]},
             "processes": {"execs": [{"path": "/home/untrusted/hello-tool/hello", "argv": "hello"}]}}
    flags = build_flags(built, [], "none")
    assert {f["severity"] for f in flags} == {"info"}
    assert "Ran a program it had just written (normal for builds and installers)" in titles(flags)
