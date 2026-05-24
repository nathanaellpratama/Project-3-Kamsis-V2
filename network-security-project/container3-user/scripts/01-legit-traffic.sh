#!/bin/bash
# ============================================================
#  LEGITIMATE TRAFFIC SIMULATOR
#  Simulates normal user browsing the web application
# ============================================================

TARGET="http://192.168.20.10"
GATEWAY="192.168.10.10"
LOG="/tmp/legit-traffic.log"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG"; }

log "=== Legitimate Traffic Simulator Started ==="
log "Target: $TARGET"

# ─────────────────────────────────────────────────────────────
#  Test basic connectivity
# ─────────────────────────────────────────────────────────────
log "--- Connectivity Test ---"
ping -c 3 "$GATEWAY"    2>&1 | tail -3
ping -c 3 192.168.20.10 2>&1 | tail -3

# ─────────────────────────────────────────────────────────────
#  Normal HTTP browsing
# ─────────────────────────────────────────────────────────────
log "--- Browsing homepage ---"
STATUS=$(curl -s -o /dev/null -w "%{http_code}" -m 10 "$TARGET/")
log "GET / → HTTP $STATUS"

log "--- Health check ---"
HEALTH=$(curl -s -m 5 "$TARGET/health.php")
log "Health: $HEALTH"

log "--- Browsing login page ---"
STATUS=$(curl -s -o /dev/null -w "%{http_code}" -m 10 "$TARGET/login.php")
log "GET /login.php → HTTP $STATUS"

# ─────────────────────────────────────────────────────────────
#  Normal login
# ─────────────────────────────────────────────────────────────
log "--- Performing normal login (alice) ---"
CSRF=$(curl -s -c /tmp/cookies.txt "$TARGET/login.php" | \
       grep -oP 'name="csrf_token" value="\K[^"]+')
log "Got CSRF token: ${CSRF:0:20}..."

RESP=$(curl -s -b /tmp/cookies.txt -c /tmp/cookies.txt \
    -d "username=alice&password=Alice@123&csrf_token=$CSRF" \
    -X POST -L "$TARGET/login.php" -w "\n%{http_code}")
STATUS=$(echo "$RESP" | tail -1)
log "POST /login.php → HTTP $STATUS"

# ─────────────────────────────────────────────────────────────
#  Browsing as logged-in user
# ─────────────────────────────────────────────────────────────
log "--- Accessing dashboard ---"
STATUS=$(curl -s -o /dev/null -w "%{http_code}" -b /tmp/cookies.txt \
    -m 10 "$TARGET/dashboard.php")
log "GET /dashboard.php → HTTP $STATUS"

# ─────────────────────────────────────────────────────────────
#  Sustained normal traffic (30 seconds)
# ─────────────────────────────────────────────────────────────
log "--- Running sustained normal traffic (30s) ---"
END=$((SECONDS + 30))
COUNT=0
while [ $SECONDS -lt $END ]; do
    curl -s -o /dev/null -b /tmp/cookies.txt \
        -m 5 "$TARGET/dashboard.php" &
    COUNT=$((COUNT+1))
    sleep 1
done
wait
log "Completed $COUNT normal requests"

# Cleanup
rm -f /tmp/cookies.txt /tmp/cookies2.txt

log "=== Legitimate Traffic Complete ==="
