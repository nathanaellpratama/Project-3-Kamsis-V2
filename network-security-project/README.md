# 🛡️ Network Security Lab — Snort IDS/IPS + ACL

Proyek keamanan jaringan 3-container dengan **Snort IDS/IPS hybrid**, **ACL iptables**, dan **real-time monitoring dashboard**.

---

## 🗺️ Arsitektur Jaringan

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         DOCKER NETWORK                                  │
│                                                                         │
│  user-net (192.168.10.0/24)         internal-net (192.168.20.0/24)     │
│                                                                         │
│  ┌──────────────────┐   ┌─────────────────────────┐   ┌─────────────┐  │
│  │  CONTAINER 3     │   │    CONTAINER 2           │   │ CONTAINER 1 │  │
│  │  User Client     │   │  Snort IDS/IPS + ACL     │   │  Web + DB   │  │
│  │                  │   │  GATEWAY / FIREWALL       │   │             │  │
│  │  192.168.10.20   ├──►│  eth0: 192.168.10.10     │   │             │  │
│  │                  │   │  eth1: 192.168.20.20  ├──►│  192.168.20.10│  │
│  │  - curl/wget     │   │                          │   │             │  │
│  │  - nmap          │   │  🔍 Snort IDS (alert)   │   │ - Nginx     │  │
│  │  - attack tools  │   │  🛡️ Snort IPS (drop)    │   │ - PHP 7.4   │  │
│  │                  │   │  🔥 iptables ACL         │   │ - MySQL 5.7 │  │
│  │                  │   │  📊 Dashboard :8888      │   │             │  │
│  └──────────────────┘   └─────────────────────────┘   └─────────────┘  │
│                                                                         │
│  Semua traffic User → Web harus melewati Snort Container                │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 📂 Struktur Project

```
network-security-project/
│
├── 📄 docker-compose.yml                # Orchestrasi 3 container
├── 📄 network-security-lab.code-workspace  # Buka di VSCode
│
├── 🐳 container1-web-db/               # Web Server + Database
│   ├── Dockerfile
│   ├── nginx/
│   │   └── default.conf               # Nginx config + security headers
│   ├── app/
│   │   ├── config.php                 # DB config, helper functions
│   │   ├── index.php                  # Homepage
│   │   ├── login.php                  # Login + CSRF + brute force protection
│   │   ├── dashboard.php              # Dashboard + security logs
│   │   ├── logout.php
│   │   └── health.php                 # Health check endpoint
│   ├── db/
│   │   └── init.sql                   # DB schema + sample data
│   └── supervisor/
│       └── supervisord.conf           # Manages Nginx + PHP-FPM + MySQL
│
├── 🐳 container2-snort-acl/            # Snort IDS/IPS + ACL Gateway
│   ├── Dockerfile
│   ├── snort/
│   │   ├── snort.conf                 # Config Snort lengkap (IDS+IPS hybrid)
│   │   ├── threshold.conf             # Rate limiting & suppression
│   │   └── rules/
│   │       ├── local.rules            # Custom rules (IDS alert + IPS drop)
│   │       ├── community.rules        # Snort community rules
│   │       ├── classification.config
│   │       └── reference.config
│   ├── acl/
│   │   ├── iptables-setup.sh          # ACL rules (whitelist, blacklist, NAT)
│   │   └── whitelist.txt              # Trusted IPs
│   ├── scripts/
│   │   ├── entrypoint.sh              # Startup orchestrator
│   │   ├── monitor-alerts.sh          # Real-time alert → auto-block
│   │   ├── update-rules.sh            # Download/update Snort rules
│   │   ├── manage-ips.sh              # Manual IP block/unblock
│   │   └── supervisord.conf
│   └── dashboard/
│       ├── app.py                     # Flask + SocketIO dashboard backend
│       └── templates/
│           └── dashboard.html         # Real-time monitoring UI
│
├── 🐳 container3-user/                 # User / Client
│   ├── Dockerfile
│   └── scripts/
│       ├── 01-legit-traffic.sh        # Normal traffic simulation
│       └── 02-attack-sim.sh           # Attack simulation (IDS/IPS testing)
│
└── .vscode/
    ├── settings.json
    └── extensions.json
```

---

## 🚀 Quick Start

### 1. Buka Project di VSCode

```bash
# Clone / download project, lalu:
code network-security-lab.code-workspace
```

### 2. Build & Start (Ctrl+Shift+B → "Start All Containers")

```bash
docker compose up --build -d
```

### 3. Verifikasi semua container berjalan

```bash
docker compose ps
# c1-web-db    → Up
# c2-snort-acl → Up
# c3-user      → Up
```

### 4. Akses layanan

| Layanan | URL | Keterangan |
|---|---|---|
| Web App | http://localhost (port 80 via docker) | Login: alice / Alice@123 |
| Dashboard | http://localhost:8888 | Snort real-time monitor |
| Snort Alert | `docker exec c2-snort-acl tail -f /var/log/snort/alert` | Raw alert |

---

## 🎮 VSCode Tasks (Ctrl+Shift+P → "Run Task")

| Task | Fungsi |
|---|---|
| 🚀 Start All Containers | `docker compose up --build -d` |
| 🛑 Stop All Containers | `docker compose down` |
| 🔍 Snort Alert Log | Tail live Snort alerts |
| 🧪 Run Attack Simulation | Jalankan attack sim di C3 |
| 🔄 Update Rules (all) | Download community + ET rules |
| 📜 Rule Status | Tampilkan statistik rules |
| 🚫 List Blocked IPs | Tampilkan IP yang diblokir |
| 🐚 Shell: * Container | Buka bash di container |
| ✅ Validate Snort Config | Test config tanpa restart |
| 📊 iptables Rules | Tampilkan semua ACL rules |

---

## 🔬 Testing IDS/IPS

### Cara 1: VSCode Task
`Ctrl+Shift+P` → `Run Task` → `🧪 Run Attack Simulation`

### Cara 2: Manual

```bash
# Masuk ke container user
docker exec -it c3-user bash

# Jalankan attack simulation
bash /scripts/02-attack-sim.sh

# Jalankan normal traffic
bash /scripts/01-legit-traffic.sh
```

### Cara 3: Lihat alerts langsung

```bash
# Terminal 1: Watch alerts
docker exec c2-snort-acl tail -f /var/log/snort/alert

# Terminal 2: Run attacks
docker exec c3-user bash /scripts/02-attack-sim.sh
```

---

## 📜 Manajemen Rules

### Update rules manual

```bash
# Update semua (Community + ET Open)
docker exec c2-snort-acl /scripts/update-rules.sh

# Update community saja
docker exec c2-snort-acl /scripts/update-rules.sh --community

# Update ET Open saja
docker exec c2-snort-acl /scripts/update-rules.sh --et-open

# Reload local rules (setelah edit local.rules)
docker exec c2-snort-acl /scripts/update-rules.sh --local

# Tampilkan statistik rules
docker exec c2-snort-acl /scripts/update-rules.sh --status

# Tambah rule custom
docker exec c2-snort-acl /scripts/update-rules.sh --add-rule

# Rollback ke backup sebelumnya
docker exec c2-snort-acl /scripts/update-rules.sh --rollback
```

### Edit rules langsung di VSCode
1. Buka `container2-snort-acl/snort/rules/local.rules`
2. Tambah rule dengan format Snort
3. Reload: `docker exec c2-snort-acl pkill -HUP snort`

---

## 🚫 Manajemen IP

```bash
# Block IP manual
docker exec c2-snort-acl /scripts/manage-ips.sh block 192.168.10.50 "suspicious activity"

# Unblock IP
docker exec c2-snort-acl /scripts/manage-ips.sh unblock 192.168.10.50

# List semua blocked IPs
docker exec c2-snort-acl /scripts/manage-ips.sh list

# Whitelist IP (tidak pernah diblokir)
docker exec c2-snort-acl /scripts/manage-ips.sh whitelist-add 192.168.10.20

# Statistik serangan
docker exec c2-snort-acl /scripts/manage-ips.sh stats

# Hapus semua blocked IPs
docker exec c2-snort-acl /scripts/manage-ips.sh flush-all
```

Atau via **Dashboard** di http://localhost:8888 (block/unblock via UI).

---

## ⚙️ Cara Kerja Snort IDS/IPS Hybrid

```
Traffic datang
    │
    ▼
[iptables NFQUEUE]  ←── semua paket masuk antrian
    │
    ▼
[Snort proses paket]
    │
    ├── Rule "alert" match → LOG alert, LANJUTKAN paket (IDS mode)
    │
    ├── Rule "drop"  match → LOG alert, BUANG paket  (IPS mode)
    │
    └── Tidak match    → LANJUTKAN paket
    
[monitor-alerts.sh]
    │ watch /var/log/snort/alert
    │
    ├── Alert threshold tercapai → iptables block src IP
    └── IPS rule triggered      → iptables block langsung
```

### Rule Format

```snort
# IDS: alert saja (monitoring)
alert tcp any any -> $HTTP_SERVERS 80 (
    msg:"Suspicious Request";
    content:"malicious";
    classtype:web-application-attack;
    sid:1099001; rev:1;
)

# IPS: alert + block paket
drop tcp any any -> $HTTP_SERVERS 80 (
    msg:"BLOCKED: Malicious Request";
    content:"malicious";
    classtype:web-application-attack;
    sid:1099002; rev:1;
)
```

---

## 🔧 Troubleshooting

### Snort tidak start
```bash
# Test config
docker exec c2-snort-acl snort -T -c /etc/snort/snort.conf

# Lihat logs
docker logs c2-snort-acl
docker exec c2-snort-acl cat /var/log/snort/startup.log
```

### Web server tidak bisa diakses
```bash
# Cek container 1
docker exec c1-web-db curl http://localhost/health.php

# Cek routing dari C3
docker exec c3-user curl -v http://192.168.20.10/
```

### Dashboard tidak muncul
```bash
# Cek port 8888
docker exec c2-snort-acl curl http://localhost:8888
docker logs c2-snort-acl | grep dashboard
```

### Reset semua
```bash
docker compose down -v    # hapus volume juga
docker compose up --build -d
```

---

## 📊 SID Ranges

| Range | Ruleset |
|---|---|
| 1000001 - 1001099 | Whitelist rules |
| 1001001 - 1001099 | Scan detection |
| 1002001 - 1002099 | Brute force |
| 1003001 - 1003099 | SQL Injection |
| 1004001 - 1004099 | XSS |
| 1005001 - 1005099 | Path Traversal / LFI |
| 1006001 - 1006099 | Command Injection |
| 1007001 - 1007099 | DoS / DDoS |
| 1008001 - 1008099 | Web Scanners |
| 1009001 - 1009099 | Protocol Anomalies |
| 1010001 - 1010099 | Application-specific |
| 1011001 - 1011099 | Outbound monitoring |
| 2000001 - 2999999 | Community rules |

---

*Network Security Lab — Snort IDS/IPS Hybrid Project*
