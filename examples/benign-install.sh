#!/bin/bash
# HARMLESS TEST SAMPLE for vmware-sandbox-mcp's sandbox_analyze: a well-behaved installer.
#
# Compare its report with suspicious-install.sh: this one only writes into its own folder
# and should come back with no high or medium flags.
#
#   sandbox_analyze(command="bash benign-install.sh", host_path="benign-install.sh")

set -e
echo "Installing hello-tool 1.0 ..."
mkdir -p ~/hello-tool
printf '#!/bin/sh\necho "Hello from hello-tool"\n' > ~/hello-tool/hello
chmod +x ~/hello-tool/hello
~/hello-tool/hello
echo "Done. Run ~/hello-tool/hello"
