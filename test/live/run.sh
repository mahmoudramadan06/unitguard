#!/usr/bin/env bash
# Live validation of unitguard apply/rollback against a real systemd manager.
# Needs root and systemd as PID 1 (e.g. a GitHub Actions ubuntu runner or a VM).
# Uses a throwaway service and never touches anything else.
set -uo pipefail

UG="${UG:-./unitguard}"
UNIT=ugtest.service
PORT=18080
WORK=$(mktemp -d)
pass=0; fail=0
ok()   { echo "PASS: $*"; pass=$((pass+1)); }
bad()  { echo "FAIL: $*"; fail=$((fail+1)); }
check(){ local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

mkdir -p /var/lib/ugtest-data
cat > /usr/local/bin/ugtest-server <<'PY'
#!/usr/bin/env python3
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/var/lib/ugtest-data/hits", "a") as f: f.write("x\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", 18080), H).serve_forever()
PY
chmod +x /usr/local/bin/ugtest-server
cat > /etc/systemd/system/$UNIT <<'UNITF'
[Unit]
Description=unitguard live test service
[Service]
ExecStart=/usr/local/bin/ugtest-server
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNITF
systemctl daemon-reload
systemctl start $UNIT
sleep 1
HC="curl -fs http://127.0.0.1:$PORT/"
check "baseline service healthy" $HC

# observe under load, generate
systemctl stop $UNIT
( sleep 2; for i in 1 2 3; do curl -fs http://127.0.0.1:$PORT/ >/dev/null || true; done ) &
$UG observe --cmd "/usr/local/bin/ugtest-server" --duration 6s --out $WORK/obs.json
wait
systemctl start $UNIT; sleep 1
$UG generate --unit $UNIT --observation $WORK/obs.json

# 1. good apply
if $UG apply --unit $UNIT --observation $WORK/obs.json --health-check "$HC" --yes; then ok "apply with healthy result"; else bad "apply with healthy result"; fi
check "service active after apply" systemctl is-active $UNIT
check "health check passes after apply" $HC
check "drop-in exists" test -f /etc/systemd/system/$UNIT.d/override.conf
echo "--- security exposure after apply"; systemd-analyze security $UNIT --no-pager 2>&1 | tail -3

# 2. rollback
if $UG rollback --unit $UNIT; then ok "manual rollback"; else bad "manual rollback"; fi
check "drop-in removed after rollback" test ! -f /etc/systemd/system/$UNIT.d/override.conf
check "service active after rollback" systemctl is-active $UNIT

# 3. bad apply must auto-roll back: observation from a different command
$UG observe --cmd "/bin/sleep 3" --duration 3s --out $WORK/bad.json
if $UG apply --unit $UNIT --observation $WORK/bad.json --health-check "$HC" --yes; then
  bad "bad apply should have failed and rolled back"
else
  ok "bad apply reported failure"
fi
sleep 2
check "service healthy after auto-rollback" $HC
check "no leftover drop-in after auto-rollback" test ! -f /etc/systemd/system/$UNIT.d/override.conf

systemctl stop $UNIT || true
rm -f /etc/systemd/system/$UNIT; systemctl daemon-reload
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
