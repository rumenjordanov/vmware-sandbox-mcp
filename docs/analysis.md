# Behavior reports

`sandbox_analyze` runs something you do not trust in a fresh sandbox and tells you what it did. One call does all of it: create, prepare, run, compare, destroy, report.

```
sandbox_analyze(command="bash install.sh", host_path="install.sh", network="web", timeout_seconds=120)
```

| Argument | Meaning |
|---|---|
| `command` | The bash command to run, in the sample's home folder. |
| `host_path` | Optional. A file or folder in the transfer folder to copy into the sample's home first. |
| `network` | `"none"` (default): no network at all. `"web"`: public websites through the filtering proxy, and every request is recorded. `"nat"` is refused, because traffic could go around the record. |
| `timeout_seconds` | 10 to 1800 (default 120). The command and everything it started are stopped at this limit. |
| `image` | Optional. One of the base images from `sandbox_images`. |
| `keep_sandbox` | Keep the sandbox afterwards for a closer look with the other tools. Default: destroyed. |

It returns a summary (`3 high, 2 medium, 4 info`), the red flags, the exit code, and the report text. The full report is written to `reports/analysis-<time>-<sandbox>/` in the transfer folder:

- `report.md` for people: red flags first, then network, programs, files, secret files opened, output, and limits.
- `findings.json` for programs: everything that was recorded, including SHA-256 hashes of the notable files.

## How it works

1. **A new sandbox** is made from the base image. Inside it, the sample gets its own account, `untrusted`, **without sudo**. Its home gets decoy secrets: an SSH key, cloud credentials, a browser password store and the like. They are plain text that says it is a decoy; nothing in them is real.
2. **Before:** an observer, running as root, records every file on the system (name, size, time, mode, owner), the users, the kernel modules and the open ports.
3. **The run:** the command runs as `untrusted` under `strace`, which records every program started, every network connection attempted and every secret file opened. At the time limit everything is stopped. Two seconds after the command ends, programs still running and new open ports are recorded, then they are stopped.
4. **After:** the system is recorded again and compared with the first record. Each change is checked against known places where programs set themselves up to start again (cron, systemd, autostart, shell startup files, SSH keys, sudoers, `ld.so.preload`, boot scripts) or change how the system works (`/etc/hosts`, package sources).
5. **The network record** comes from the proxy on your PC (`web` mode), not from inside the sandbox, so the sample cannot hide or fake it.
6. **The sandbox is destroyed** and the report is written.

## What gets flagged

| Severity | Examples |
|---|---|
| High | Sets itself up to start again (cron, service, autostart, shell startup, SSH key). Reads the decoy secrets. Drops a program in a hidden or temporary place, or runs one from there. Opens a port and waits for connections. Creates a set-user-ID program, a user or a kernel module. Changes system files, which needs root, so it may have broken out of its account. |
| Medium | Leaves programs running. Tries to read other secret files (`/etc/shadow`). Tries `sudo`, `su` or `pkexec`. Tries to reach your local network or sites not on your list (blocked by the proxy). Tries to connect around the proxy. |
| Info | Programs created and run in plain sight (normal for builds), sites contacted, exit code, the time limit reached, changes the system made by itself. |

Changes by the system's own background activity (logs, caches of the desktop account) are counted but not listed.

## Try it

Two harmless samples are in [`examples/`](../examples):

- [`suspicious-install.sh`](../examples/suspicious-install.sh) imitates a malicious installer: it hides a program, sets it up to start again in four ways, adds an SSH key, reads the decoys, calls home, leaves a server listening and tries sudo. Every step should show up as a flag.
- [`benign-install.sh`](../examples/benign-install.sh) only writes into its own folder and should come back with no high or medium flags.

Copy one into your transfer folder and ask your agent: *"Analyze suspicious-install.sh with web access and tell me what it does."*

## Base image requirements

The image needs passwordless `sudo`, `python3` and, for full tracing, `strace`. `scripts/prepare-base-vm.sh` installs all three. Without `strace`, programs are sampled four times a second instead, so short-lived ones can be missing; the report says so. In `web` mode a missing `strace` is installed for that one run.

## Limits

- **What was seen, not a verdict.** A program can notice it is in a virtual machine, wait longer than the time limit, or only act on certain dates or machines, and then do nothing here. A clean report does not prove something is safe.
- **The sample runs as an account without sudo.** That is how most install scripts from the internet are run by careful people, but it means anything that needs root just fails here. If the sample breaks out of its account, everything recorded inside the sandbox could have been changed; the network record would still be right.
- **One run.** Different input, a different time or network access can change what it does.
- **Decoy reads are recorded; what happens to the data afterwards only where it shows up in the network record.** HTTPS content is not visible, only which sites were contacted.
- **The sandbox's own `debian` account is left out of the comparison** (its desktop keeps writing caches), so a sample that escapes into that account is only seen through its programs and network.
- **Large runs are cut.** At most 1,500 programs, 1,000 connections and 2,000 files per list are kept; the counts of what was left out are in `findings.json`.
