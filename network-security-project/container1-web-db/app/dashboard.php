<?php
require_once 'config.php';
session_start();

if (!isset($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

$db       = getDB();
$clientIP = getClientIP();

// ── Fetch stats ───────────────────────────────────────────────
$userCount    = $db->query("SELECT COUNT(*) FROM users")->fetchColumn();
$productCount = $db->query("SELECT COUNT(*) FROM products")->fetchColumn();
$orderCount   = $db->query("SELECT COUNT(*) FROM orders")->fetchColumn();
$secLogs      = $db->query("SELECT * FROM security_logs ORDER BY created_at DESC LIMIT 10")->fetchAll();

// ── Fetch products for current user ───────────────────────────
$products = $db->query("SELECT * FROM products ORDER BY created_at DESC LIMIT 5")->fetchAll();
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Dashboard — <?= APP_NAME ?></title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; }
header { background: #1e293b; padding: 16px 32px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; }
.logo { font-size: 1.2rem; font-weight: 700; color: #38bdf8; }
.user-info { display: flex; align-items: center; gap: 16px; }
.user-badge { background: #0f172a; padding: 6px 14px; border-radius: 20px; font-size: .85rem; color: #94a3b8; }
.role-badge { padding: 4px 10px; border-radius: 20px; font-size: .75rem; font-weight: 600; }
.role-admin { background: #7c3aed; color: white; }
.role-user  { background: #0369a1; color: white; }
.logout { color: #ef4444; text-decoration: none; font-size: .85rem; }
.main { padding: 32px; }
h2 { font-size: 1.4rem; margin-bottom: 24px; color: #f1f5f9; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 32px; }
.stat-card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; text-align: center; }
.stat-card .number { font-size: 2.2rem; font-weight: 800; color: #38bdf8; }
.stat-card .label  { color: #64748b; font-size: .85rem; margin-top: 4px; }
.section { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; margin-bottom: 24px; }
.section h3 { color: #f1f5f9; margin-bottom: 16px; font-size: 1rem; }
table { width: 100%; border-collapse: collapse; font-size: .875rem; }
th { text-align: left; padding: 10px 12px; color: #64748b; border-bottom: 1px solid #334155; font-weight: 600; }
td { padding: 10px 12px; border-bottom: 1px solid #1e293b; }
tr:last-child td { border-bottom: none; }
tr:hover td { background: #0f172a; }
.severity { padding: 3px 10px; border-radius: 20px; font-size: .75rem; font-weight: 600; }
.severity-low      { background: #052e16; color: #6ee7b7; }
.severity-medium   { background: #431407; color: #fdba74; }
.severity-high     { background: #450a0a; color: #fca5a5; }
.severity-critical { background: #3b0764; color: #d8b4fe; }
</style>
</head>
<body>
<header>
    <div class="logo">🛡️ SecureLab Dashboard</div>
    <div class="user-info">
        <span class="user-badge">👤 <?= htmlspecialchars($_SESSION['username']) ?></span>
        <span class="role-badge role-<?= $_SESSION['role'] ?>"><?= strtoupper($_SESSION['role']) ?></span>
        <a href="logout.php" class="logout">Logout →</a>
    </div>
</header>

<div class="main">
    <h2>Selamat datang, <?= htmlspecialchars($_SESSION['username']) ?>!</h2>

    <div class="stats">
        <div class="stat-card">
            <div class="number"><?= $userCount ?></div>
            <div class="label">👥 Total Users</div>
        </div>
        <div class="stat-card">
            <div class="number"><?= $productCount ?></div>
            <div class="label">📦 Products</div>
        </div>
        <div class="stat-card">
            <div class="number"><?= $orderCount ?></div>
            <div class="label">🛒 Orders</div>
        </div>
        <div class="stat-card">
            <div class="number"><?= count($secLogs) ?></div>
            <div class="label">🔒 Security Events</div>
        </div>
    </div>

    <!-- Security Logs -->
    <div class="section">
        <h3>🚨 Security Logs (10 Terbaru)</h3>
        <table>
            <thead>
                <tr>
                    <th>Waktu</th>
                    <th>Event</th>
                    <th>Source IP</th>
                    <th>Deskripsi</th>
                    <th>Severity</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($secLogs as $log): ?>
                <tr>
                    <td><?= date('d/m H:i:s', strtotime($log['created_at'])) ?></td>
                    <td><?= htmlspecialchars($log['event_type']) ?></td>
                    <td><?= htmlspecialchars($log['source_ip']) ?></td>
                    <td><?= htmlspecialchars($log['description']) ?></td>
                    <td><span class="severity severity-<?= $log['severity'] ?>"><?= strtoupper($log['severity']) ?></span></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <!-- Products Table -->
    <div class="section">
        <h3>📦 Produk Terbaru</h3>
        <table>
            <thead>
                <tr><th>Nama</th><th>Kategori</th><th>Harga</th><th>Stok</th></tr>
            </thead>
            <tbody>
                <?php foreach ($products as $p): ?>
                <tr>
                    <td><?= htmlspecialchars($p['name']) ?></td>
                    <td><?= htmlspecialchars($p['category']) ?></td>
                    <td>Rp <?= number_format($p['price'], 0, ',', '.') ?></td>
                    <td><?= $p['stock'] ?></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
</body>
</html>
