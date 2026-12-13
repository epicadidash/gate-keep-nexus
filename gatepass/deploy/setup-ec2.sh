#!/usr/bin/env bash
# One-command setup for an EC2 instance (Amazon Linux 2023 or Ubuntu).
#   cd ~/gatepass && bash deploy/setup-ec2.sh            # app + HTTPS tunnel
#   bash deploy/setup-ec2.sh --no-tunnel                  # app only (you bring your own HTTPS)
# Safe to run again: it keeps your existing secrets in /etc/gatepass.env.
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_USER="$(id -un)"
ENV_FILE=/etc/gatepass.env
WITH_TUNNEL=1
[ "${1:-}" = "--no-tunnel" ] && WITH_TUNNEL=0

say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

[ "$(id -u)" -ne 0 ] || die "Run this as your normal user (e.g. ec2-user), not root. It calls sudo when needed."
[ -f "$APP_DIR/server.js" ] || die "server.js not found in $APP_DIR"

say "1/6  Node.js 20+"
need_node=1
if command -v node >/dev/null 2>&1; then
  [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ] && need_node=0
fi
if [ "$need_node" = 1 ]; then
  if command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y nodejs20 nodejs20-npm \
      || { curl -fsSL https://rpm.nodesource.com/setup_20.x | sudo bash - && sudo dnf install -y nodejs; }
  elif command -v apt-get >/dev/null 2>&1; then
    curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt-get install -y nodejs
  else
    die "Install Node.js 20 or newer, then run this script again."
  fi
fi
command -v node >/dev/null 2>&1 || die "node not found after install"
NODE_BIN="$(command -v node)"
echo "node $(node -v) at $NODE_BIN"

say "2/6  Dependencies (AWS SDK)"
cd "$APP_DIR"
npm install --omit=dev --no-audit --no-fund
ls node_modules/@aws-sdk/lib-dynamodb >/dev/null || die "npm install did not install the AWS SDK"

say "3/6  Configuration ($ENV_FILE)"
if [ ! -f "$ENV_FILE" ]; then
  TOKEN="$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' || true)"
  REGION="$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/placement/region || true)"
  REGION="${REGION:-${AWS_REGION:-us-east-1}}"
  sudo tee "$ENV_FILE" >/dev/null <<EOT
TABLE_NAME=GatePass
AWS_REGION=$REGION
PORT=3000
SIGNING_SECRET=$(rand_hex 32)
ADMIN_KEY=$(rand_hex 10)
SCANNER_KEY=$(rand_hex 8)
EOT
  sudo chmod 600 "$ENV_FILE"
  echo "created $ENV_FILE (region $REGION)"
else
  echo "keeping existing $ENV_FILE"
fi

say "4/6  GatePass service"
sudo tee /etc/systemd/system/gatepass.service >/dev/null <<EOT
[Unit]
Description=GatePass API + web app
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$NODE_BIN server.js
Restart=always
RestartSec=2
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOT
sudo systemctl daemon-reload
sudo systemctl enable gatepass >/dev/null
sudo systemctl restart gatepass
sleep 2
curl -fsS http://localhost:3000/api/health >/dev/null || { sudo journalctl -u gatepass -n 30 --no-pager; die "service did not start"; }
echo "service is up"

SK="$(sudo sed -n 's/^SCANNER_KEY=//p' "$ENV_FILE")"
code="$(curl -s -o /tmp/gp-smoke -w '%{http_code}' -H "x-scanner-key: $SK" 'http://localhost:3000/api/count?eventId=smoke' || true)"
if [ "$code" = "200" ]; then
  echo "DynamoDB table reachable: OK"
else
  printf '\033[1;33mWARNING: DynamoDB check failed (HTTP %s): %s\033[0m\n' "$code" "$(cat /tmp/gp-smoke 2>/dev/null)"
  echo "  -> Create the table GatePass (partition key ticketId, String) in region $(sudo sed -n 's/^AWS_REGION=//p' "$ENV_FILE"),"
  echo "  -> and attach the IAM role from deploy/iam-policy.json to this instance."
fi

if [ "$WITH_TUNNEL" = 1 ]; then
  say "5/6  HTTPS tunnel (Cloudflare quick tunnel, no domain needed)"
  case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported CPU $(uname -m)" ;;
  esac
  if [ ! -x /usr/local/bin/cloudflared ]; then
    sudo curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$ARCH" -o /usr/local/bin/cloudflared
    sudo chmod +x /usr/local/bin/cloudflared
  fi
  sudo tee /etc/systemd/system/gatepass-tunnel.service >/dev/null <<EOT
[Unit]
Description=GatePass HTTPS tunnel
After=network-online.target gatepass.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/cloudflared tunnel --no-autoupdate --url http://localhost:3000
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOT
  sudo systemctl daemon-reload
  sudo systemctl enable gatepass-tunnel >/dev/null
  sudo systemctl restart gatepass-tunnel
else
  say "5/6  HTTPS tunnel skipped (--no-tunnel)"
fi

say "6/6  Done"
bash "$APP_DIR/deploy/show-urls.sh"
