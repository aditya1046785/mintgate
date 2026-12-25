export function generateLinuxMintLaunchScript(port = 3000): string {
  return `#!/usr/bin/env bash
# MintGate Read-Only MCP Server Launcher for Linux Mint
set -euo pipefail

APP_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
PORT="\${PORT:-${port}}"

echo "Starting MintGate Read-Only MCP Server on Linux Mint..."

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js 20+ is required. Install it via nvm or NodeSource:"
  echo "  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -"
  echo "  sudo apt-get install -y nodejs"
  exit 1
fi

cd "\$APP_DIR"

if [ ! -d "node_modules" ]; then
  echo "Installing dependencies..."
  npm install
fi

if [ ! -f "dist-server/server.js" ]; then
  echo "Building MintGate GUI and MCP server..."
  npm run build
fi

echo "Dashboard GUI:  http://127.0.0.1:\${PORT}"
echo "MCP HTTP URL:   http://127.0.0.1:\${PORT}/mcp"
echo "MCP SSE URL:    http://127.0.0.1:\${PORT}/mcp/sse"
echo ""
echo "Tip: To share securely with another laptop, run in a second terminal:"
echo "  cloudflared tunnel --url http://127.0.0.1:\${PORT}"
echo ""

# Open the MintGate GUI automatically on Linux Mint desktop
(sleep 1.2 && command -v xdg-open >/dev/null 2>&1 && xdg-open "http://127.0.0.1:\${PORT}" >/dev/null 2>&1) &

PORT="\$PORT" HOST="127.0.0.1" npm start
`;
}

export function generateLinuxMintDesktopEntry(installDir = '$HOME/mintgate'): string {
  return `[Desktop Entry]
Version=1.0
Type=Application
Name=MintGate MCP Server
Comment=Read-only MCP server and real-time code inspector with secret permission gating
Exec=bash -lc "cd ${installDir} && ./mintgate-start.sh"
Terminal=true
Categories=Development;Utility;
StartupNotify=true
`;
}
