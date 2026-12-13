#!/usr/bin/env bash
# Print the public URL and the keys. Run any time:  bash deploy/show-urls.sh
ENV_FILE=/etc/gatepass.env
get() { sudo sed -n "s/^$1=//p" "$ENV_FILE"; }
URL=""
for i in $(seq 1 30); do
  URL="$(sudo journalctl -u gatepass-tunnel --no-pager 2>/dev/null | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -1 || true)"
  [ -n "$URL" ] && break
  systemctl is-enabled gatepass-tunnel >/dev/null 2>&1 || break
  sleep 1
done
echo
echo "  ┌──────────────────────────────────────────────────────────────"
if [ -n "$URL" ]; then
echo "  │ Public URL   : $URL"
echo "  │ Admin page   : $URL/admin"
echo "  │ Scanner page : $URL/scan"
else
echo "  │ Public URL   : (no tunnel running - put your own HTTPS proxy in front of http://localhost:3000)"
fi
echo "  │ Admin key    : $(get ADMIN_KEY)"
echo "  │ Scanner key  : $(get SCANNER_KEY)"
echo "  │ Table/region : $(get TABLE_NAME) / $(get AWS_REGION)"
echo "  └──────────────────────────────────────────────────────────────"
echo "  The quick-tunnel URL changes if the tunnel restarts. Re-run this script to see it."
echo "  Logs: sudo journalctl -u gatepass -f"
echo
