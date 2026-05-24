#!/bin/bash
# ============================================================
#  ACL / IPTABLES SETUP SCRIPT
#  Container 2: Network Security Gateway
#
#  Topology:
#    eth0 = user-net     (192.168.10.0/24)
#    eth1 = internal-net (192.168.20.0/24)
# ============================================================

set -e

IFACE_USER="eth0"
IFACE_INTERNAL="eth1"
LOG_FILE="/var/log/snort/iptables.log"
BLOCKED_IPS_FILE="/var/log/snort/blocked_ips.log"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] ACL: $*" | tee -a "$LOG_FILE"; }

log "Starting ACL / iptables setup..."

# ─────────────────────────────────────────────────────────────
#  STEP 1 : Flush existing rules
# ─────────────────────────────────────────────────────────────
iptables -F INPUT
iptables -F OUTPUT
iptables -F FORWARD
iptables -t nat    -F
iptables -t mangle -F
iptables -X 2>/dev/null || true

# ─────────────────────────────────────────────────────────────
#  STEP 2 : Create custom chains
# ─────────────────────────────────────────────────────────────
iptables -N BLACKLIST    2>/dev/null || iptables -F BLACKLIST
iptables -N ACL_INBOUND  2>/dev/null || iptables -F ACL_INBOUND
iptables -N ACL_FORWARD  2>/dev/null || iptables -F ACL_FORWARD
iptables -N IPS_DROP     2>/dev/null || iptables -F IPS_DROP
iptables -N LOG_AND_DROP 2>/dev/null || iptables -F LOG_AND_DROP

# ─────────────────────────────────────────────────────────────
#  STEP 3 : Default policies
# ─────────────────────────────────────────────────────────────
iptables -P INPUT   DROP
iptables -P OUTPUT  ACCEPT
iptables -P FORWARD DROP

# ─────────────────────────────────────────────────────────────
#  STEP 4 : Loopback
# ─────────────────────────────────────────────────────────────
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# ─────────────────────────────────────────────────────────────
#  STEP 5 : Stateful connection tracking
# ─────────────────────────────────────────────────────────────
iptables -A INPUT   -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# ─────────────────────────────────────────────────────────────
#  STEP 6 : LOG_AND_DROP chain (logging dropped packets)
# ─────────────────────────────────────────────────────────────
iptables -A LOG_AND_DROP -m limit --limit 5/min --limit-burst 10 \
    -j LOG --log-prefix "[IPT-DROPPED] " --log-level 4
iptables -A LOG_AND_DROP -j DROP

# ─────────────────────────────────────────────────────────────
#  STEP 7 : BLACKLIST chain (dynamically blocked IPs)
# ─────────────────────────────────────────────────────────────
iptables -A BLACKLIST -m limit --limit 2/min \
    -j LOG --log-prefix "[IPT-BLACKLIST] " --log-level 4
iptables -A BLACKLIST -j DROP

# Hook BLACKLIST into FORWARD and INPUT
iptables -A FORWARD -j BLACKLIST
iptables -A INPUT   -j BLACKLIST

# ─────────────────────────────────────────────────────────────
#  STEP 8 : ACL INPUT rules (traffic TO this container)
# ─────────────────────────────────────────────────────────────

# Allow SSH from user-net for management (optional, can disable)
iptables -A ACL_INBOUND -i "$IFACE_USER" -p tcp --dport 22 -j ACCEPT

# Allow monitoring dashboard
iptables -A ACL_INBOUND -i "$IFACE_USER" -p tcp --dport 8888 -j ACCEPT

# Allow ICMP (ping to gateway)
iptables -A ACL_INBOUND -p icmp --icmp-type echo-request -j ACCEPT

# Block everything else to this container
iptables -A ACL_INBOUND -j LOG_AND_DROP

iptables -A INPUT -j ACL_INBOUND

# ─────────────────────────────────────────────────────────────
#  STEP 9 : ACL FORWARD rules (traffic THROUGH this container)
# ─────────────────────────────────────────────────────────────

# --- Rate limiting for SYN flood prevention ---
iptables -A ACL_FORWARD -p tcp --syn \
    -m limit --limit 100/s --limit-burst 200 -j ACCEPT
iptables -A ACL_FORWARD -p tcp --syn -j LOG_AND_DROP

# --- ICMP rate limiting ---
iptables -A ACL_FORWARD -p icmp \
    -m limit --limit 10/s --limit-burst 20 -j ACCEPT
iptables -A ACL_FORWARD -p icmp -j LOG_AND_DROP

# --- Allow HTTP/HTTPS to web server ---
iptables -A ACL_FORWARD \
    -i "$IFACE_USER" -o "$IFACE_INTERNAL" \
    -d 192.168.20.10 -p tcp -m multiport --dports 80,443 \
    -m conntrack --ctstate NEW,ESTABLISHED \
    -j ACCEPT

# --- Block direct DB access (MySQL port 3306) ---
iptables -A ACL_FORWARD \
    -d 192.168.20.10 -p tcp --dport 3306 \
    -j LOG_AND_DROP

# --- Block Telnet to internal ---
iptables -A ACL_FORWARD \
    -d 192.168.20.0/24 -p tcp --dport 23 \
    -j LOG_AND_DROP

# --- Block NetBIOS / SMB ---
iptables -A ACL_FORWARD \
    -p tcp -m multiport --dports 135,139,445 \
    -j LOG_AND_DROP
iptables -A ACL_FORWARD \
    -p udp -m multiport --dports 135,137,138,139 \
    -j LOG_AND_DROP

# --- Block RDP ---
iptables -A ACL_FORWARD \
    -p tcp --dport 3389 \
    -j LOG_AND_DROP

# --- Allow ICMP ping through ---
iptables -A ACL_FORWARD \
    -i "$IFACE_USER" -o "$IFACE_INTERNAL" \
    -p icmp --icmp-type echo-request \
    -j ACCEPT

# --- Allow DNS through ---
iptables -A ACL_FORWARD \
    -p udp --dport 53 -j ACCEPT
iptables -A ACL_FORWARD \
    -p tcp --dport 53 -j ACCEPT

# --- Default forward drop with logging ---
iptables -A ACL_FORWARD -m limit --limit 3/min \
    -j LOG --log-prefix "[IPT-FWD-DROP] " --log-level 4
iptables -A ACL_FORWARD -j DROP

iptables -A FORWARD -j ACL_FORWARD

# ─────────────────────────────────────────────────────────────
#  STEP 10 : NAT (Masquerade for internal → external) 
# ─────────────────────────────────────────────────────────────
iptables -t nat -A POSTROUTING -s 192.168.10.0/24 -o "$IFACE_INTERNAL" -j MASQUERADE
iptables -t nat -A POSTROUTING -s 192.168.20.0/24 -o "$IFACE_USER"     -j MASQUERADE

# ─────────────────────────────────────────────────────────────
#  STEP 11 : Anti-spoofing (mangle table)
# ─────────────────────────────────────────────────────────────
iptables -t mangle -A PREROUTING -s 127.0.0.0/8   ! -i lo -j DROP
iptables -t mangle -A PREROUTING -s 0.0.0.0/8        -j DROP
iptables -t mangle -A PREROUTING -s 240.0.0.0/4      -j DROP

# ─────────────────────────────────────────────────────────────
#  STEP 12 : NFQUEUE for Snort inline IPS
# ─────────────────────────────────────────────────────────────
# Route all forwarded packets through Snort NFQUEUE
# Snort will DROP malicious and ACCEPT legitimate packets
iptables -I FORWARD 1 -j NFQUEUE --queue-num 0 --queue-bypass

log "ACL rules loaded successfully"
log "Rules summary:"
iptables -L -n --line-numbers 2>/dev/null | head -60 | tee -a "$LOG_FILE"

# ─────────────────────────────────────────────────────────────
#  HELPER FUNCTIONS (callable from other scripts)
# ─────────────────────────────────────────────────────────────

block_ip() {
    local IP="$1"
    local REASON="${2:-manual block}"
    if [ -n "$IP" ]; then
        iptables -I BLACKLIST 1 -s "$IP" -j DROP
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] BLOCKED: $IP | Reason: $REASON" >> "$BLOCKED_IPS_FILE"
        log "IP $IP added to BLACKLIST — $REASON"
    fi
}

unblock_ip() {
    local IP="$1"
    iptables -D BLACKLIST -s "$IP" -j DROP 2>/dev/null && \
        log "IP $IP removed from BLACKLIST" || \
        log "IP $IP not found in BLACKLIST"
}

list_blocked() {
    log "Currently blocked IPs:"
    iptables -L BLACKLIST -n --line-numbers | grep DROP
}

# Export functions for use by other scripts
export -f block_ip unblock_ip list_blocked
