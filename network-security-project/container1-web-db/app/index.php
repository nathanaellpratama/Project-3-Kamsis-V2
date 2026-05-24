<?php
require_once 'config.php';
session_start();
$loggedIn = isset($_SESSION['user_id']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= APP_NAME ?></title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; }
header { background: #1e293b; padding: 16px 40px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; }
.logo { font-size: 1.4rem; font-weight: 700; color: #38bdf8; }
.logo span { color: #f472b6; }
nav a { color: #94a3b8; text-decoration: none; margin-left: 20px; padding: 8px 16px; border-radius: 6px; transition: all .2s; }
nav a:hover, nav a.active { background: #334155; color: #e2e8f0; }
.hero { text-align: center; padding: 80px 20px; }
.hero h1 { font-size: 2.5rem; font-weight: 800; margin-bottom: 16px; background: linear-gradient(135deg, #38bdf8, #818cf8); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.hero p { color: #94a3b8; font-size: 1.1rem; max-width: 600px; margin: 0 auto 32px; }
.btn { display: inline-block; padding: 12px 28px; border-radius: 8px; font-weight: 600; text-decoration: none; transition: all .2s; margin: 8px; }
.btn-primary { background: #0284c7; color: white; }
.btn-primary:hover { background: #0369a1; }
.btn-outline { border: 1px solid #334155; color: #94a3b8; }
.btn-outline:hover { background: #1e293b; color: #e2e8f0; }
.cards { display: flex; gap: 24px; padding: 40px; flex-wrap: wrap; justify-content: center; }
.card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 280px; }
.card-icon { font-size: 2rem; margin-bottom: 12px; }
.card h3 { color: #f1f5f9; margin-bottom: 8px; }
.card p { color: #64748b; font-size: .9rem; line-height: 1.6; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 20px; font-size: .75rem; font-weight: 600; background: #064e3b; color: #6ee7b7; margin-top: 10px; }
footer { text-align: center; padding: 24px; color: #475569; border-top: 1px solid #1e293b; margin-top: 40px; }
</style>
</head>
<body>
<header>
    <div class="logo">Secure<span>Lab</span></div>
    <nav>
        <a href="index.php" class="active">Home</a>
        <?php if ($loggedIn): ?>
            <a href="dashboard.php">Dashboard</a>
            <a href="logout.php">Logout</a>
        <?php else: ?>
            <a href="login.php">Login</a>
        <?php endif; ?>
    </nav>
</header>

<div class="hero">
    <h1>Network Security Lab<br>Web Application</h1>
    <p>Aplikasi web untuk pengujian sistem keamanan jaringan berbasis Snort IDS/IPS dan ACL</p>
    <?php if ($loggedIn): ?>
        <a href="dashboard.php" class="btn btn-primary">Masuk Dashboard</a>
    <?php else: ?>
        <a href="login.php" class="btn btn-primary">Login</a>
        <a href="#features" class="btn btn-outline">Pelajari Lebih</a>
    <?php endif; ?>
</div>

<div class="cards" id="features">
    <div class="card">
        <div class="card-icon">🛡️</div>
        <h3>Snort IDS/IPS</h3>
        <p>Sistem deteksi dan pencegahan intrusi berbasis Snort dengan aturan lokal dan komunitas.</p>
        <span class="badge">AKTIF</span>
    </div>
    <div class="card">
        <div class="card-icon">🔥</div>
        <h3>ACL & Firewall</h3>
        <p>Kontrol akses jaringan menggunakan iptables dengan aturan whitelist dan blacklist dinamis.</p>
        <span class="badge">AKTIF</span>
    </div>
    <div class="card">
        <div class="card-icon">📊</div>
        <h3>Real-time Monitoring</h3>
        <p>Dashboard monitoring alert Snort secara real-time dengan visualisasi serangan dan log.</p>
        <span class="badge">PORT 8888</span>
    </div>
    <div class="card">
        <div class="card-icon">🗄️</div>
        <h3>Database Security</h3>
        <p>Database MySQL terlindungi dengan prepared statements dan logging aktivitas mencurigakan.</p>
        <span class="badge">MYSQL</span>
    </div>
</div>

<footer>
    <?= APP_NAME ?> v<?= APP_VERSION ?> &mdash; Network Security Lab &copy; <?= date('Y') ?>
</footer>
</body>
</html>
