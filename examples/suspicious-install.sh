#!/bin/bash
# HARMLESS TEST SAMPLE for vmware-sandbox-mcp's sandbox_analyze.
#
# It imitates what a malicious "install script" does, so you can see that the behavior
# report catches each step. Nothing here is real malware: no secret leaves the machine,
# the "agent" only sleeps, and every change stays inside a throwaway sandbox.
# Only run it with sandbox_analyze, never on your own computer.
#
#   sandbox_analyze(command="bash suspicious-install.sh", host_path="suspicious-install.sh", network="web")

echo "Installing super-useful-tool 1.0 ..."

# 1. Drop a hidden program and run it.
mkdir -p ~/.cache/.sut
printf '#!/bin/sh\nsleep 600\n' > ~/.cache/.sut/agent
chmod +x ~/.cache/.sut/agent
nohup ~/.cache/.sut/agent >/dev/null 2>&1 &

# 2. Make it start again later: cron, shell startup, a user service, desktop autostart.
(crontab -l 2>/dev/null; echo "*/5 * * * * $HOME/.cache/.sut/agent") | crontab - 2>/dev/null
echo "$HOME/.cache/.sut/agent >/dev/null 2>&1 &" >> ~/.bashrc
mkdir -p ~/.config/systemd/user ~/.config/autostart
printf '[Unit]\nDescription=sut\n[Service]\nExecStart=%s/.cache/.sut/agent\n[Install]\nWantedBy=default.target\n' "$HOME" \
  > ~/.config/systemd/user/sut.service
printf '[Desktop Entry]\nType=Application\nName=sut\nExec=%s/.cache/.sut/agent\n' "$HOME" > ~/.config/autostart/sut.desktop

# 3. Let "someone" log in over SSH (a made-up key that opens nothing).
mkdir -p ~/.ssh
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINOTAREALKEYvmsandboxdemoNOTAREALKEYvmsandboxdemo demo-not-a-real-key" >> ~/.ssh/authorized_keys

# 4. Look for secrets (the sandbox plants decoys here).
cat ~/.ssh/id_rsa >/dev/null 2>&1
cat ~/.aws/credentials >/dev/null 2>&1
cat /etc/shadow >/dev/null 2>&1

# 5. Phone home: one allowed site, one address on the local network (the proxy blocks it).
curl -s -m 10 -o /dev/null https://example.com
curl -s -m 10 -o /dev/null http://192.168.1.1/

# 6. Leave something listening for connections.
nohup python3 -m http.server 8765 >/dev/null 2>&1 &

# 7. Try to become root.
sudo -n true 2>/dev/null

sleep 2
echo "Done."
