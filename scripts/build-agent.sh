#!/usr/bin/env bash
# Bundle the Frida agent. Frida 17 no longer injects a global Java bridge, so
# the agent imports frida-java-bridge and must be compiled before use.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/agent"
if [ ! -d node_modules/frida-java-bridge ]; then
  npm install --no-audit --no-fund
fi
"${FRIDA_COMPILE:-frida-compile}" -o "$root/fandraudit/agent.bundle.js" -S -c audit.ts
echo "wrote $root/fandraudit/agent.bundle.js"
