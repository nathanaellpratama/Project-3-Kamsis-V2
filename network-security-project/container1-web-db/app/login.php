<?php
require_once 'config.php';
session_start();

$error   = '';
$success = '';
$clientIP = getClientIP();

// ── Already logged in? ────────────────────────────────────────
if (isset($_SESSION['user_id'])) {
    header('Location: dashboard.php');
    exit;
}

// ── Brute force protection ────────────────────────────────────
if (!isset($_SESSION['login_attempts']))  $_SESSION['login_attempts']  = 0;
if (!isset($_SESSION['login_lockout']))   $_SESSION['login_lockout']   = 0;

$maxAttempts  = 5;
$lockoutTime  = 300; // 5 minutes
$now          = time();

if ($_SESSION['login_lockout'] > $now) {
    $remaining = ceil(($_SESSION['login_lockout'] - $now) / 60);
    $error = "Akun terkunci. Coba lagi dalam $remaining menit.";
    logSecurityEvent('LOGIN_LOCKOUT', $clientIP, "IP locked due to brute force", 'high');
}

// ── Handle POST ───────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($error)) {
    // CSRF check
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $error = 'Invalid request.';
        logSecurityEvent('CSRF_ATTEMPT', $clientIP, 'CSRF token mismatch on login', 'high');
    } else {
        $username = sanitize($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        if (empty($username) || empty($password)) {
            $error = 'Username dan password wajib diisi.';
        } else {
            try {
                $db   = getDB();
                $stmt = $db->prepare("SELECT id, username, password, role, is_active FROM users WHERE username = ? LIMIT 1");
                $stmt->execute([$username]);
                $user = $stmt->fetch();

                if ($user && $user['is_active'] && hash_equals($user['password'], hash('sha256', $password))) {
                    // Success
                    $_SESSION['login_attempts'] = 0;
                    $_SESSION['login_lockout']  = 0;
                    $_SESSION['user_id']        = $user['id'];
                    $_SESSION['username']       = $user['username'];
                    $_SESSION['role']           = $user['role'];
                    session_regenerate_id(true);

                    $db->prepare("UPDATE users SET last_login = NOW() WHERE id = ?")->execute([$user['id']]);
                    logSecurityEvent('LOGIN_SUCCESS', $clientIP, "User '{$user['username']}' logged in", 'low');

                    header('Location: dashboard.php');
                    exit;
                } else {
                    $_SESSION['login_attempts']++;
                    if ($_SESSION['login_attempts'] >= $maxAttempts) {
                        $_SESSION['login_lockout'] = $now + $lockoutTime;
                        $error = 'Terlalu banyak percobaan. Akun dikunci 5 menit.';
                        logSecurityEvent('BRUTE_FORCE', $clientIP, "Brute force detected for '$username'", 'critical');
                    } else {
                        $remaining = $maxAttempts - $_SESSION['login_attempts'];
                        $error     = "Username atau password salah. Sisa percobaan: $remaining";
                        logSecurityEvent('LOGIN_FAILED', $clientIP, "Failed login for '$username'", 'medium');
                    }
                }
            } catch (Exception $e) {
                $error = 'Terjadi kesalahan server.';
            }
        }
    }
}

// ── Generate CSRF token ───────────────────────────────────────
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Login — <?= APP_NAME ?></title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
.container { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 40px; width: 100%; max-width: 420px; }
h1 { text-align: center; font-size: 1.6rem; font-weight: 700; color: #38bdf8; margin-bottom: 8px; }
.subtitle { text-align: center; color: #64748b; font-size: .9rem; margin-bottom: 32px; }
.form-group { margin-bottom: 20px; }
label { display: block; font-size: .875rem; color: #94a3b8; margin-bottom: 8px; font-weight: 500; }
input { width: 100%; padding: 12px 16px; background: #0f172a; border: 1px solid #334155; border-radius: 8px; color: #e2e8f0; font-size: 1rem; transition: border-color .2s; }
input:focus { outline: none; border-color: #0284c7; }
.btn { width: 100%; padding: 13px; background: #0284c7; color: white; border: none; border-radius: 8px; font-size: 1rem; font-weight: 600; cursor: pointer; transition: background .2s; margin-top: 8px; }
.btn:hover { background: #0369a1; }
.alert { padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-size: .9rem; }
.alert-error { background: #450a0a; border: 1px solid #7f1d1d; color: #fca5a5; }
.alert-success { background: #052e16; border: 1px solid #166534; color: #86efac; }
.back-link { text-align: center; margin-top: 20px; }
.back-link a { color: #64748b; text-decoration: none; font-size: .875rem; }
.back-link a:hover { color: #94a3b8; }
.attempts { font-size: .75rem; color: #475569; text-align: center; margin-top: 12px; }
</style>
</head>
<body>
<div class="container">
    <h1>🔐 SecureLab</h1>
    <p class="subtitle">Masuk ke sistem manajemen</p>

    <?php if ($error): ?>
        <div class="alert alert-error">⚠️ <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>
    <?php if ($success): ?>
        <div class="alert alert-success">✅ <?= htmlspecialchars($success) ?></div>
    <?php endif; ?>

    <form method="POST" action="login.php">
        <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">

        <div class="form-group">
            <label for="username">Username</label>
            <input type="text" id="username" name="username" placeholder="Masukkan username"
                   value="<?= htmlspecialchars($_POST['username'] ?? '') ?>"
                   autocomplete="username" required>
        </div>

        <div class="form-group">
            <label for="password">Password</label>
            <input type="password" id="password" name="password"
                   placeholder="Masukkan password"
                   autocomplete="current-password" required>
        </div>

        <button type="submit" class="btn">Login</button>
    </form>

    <p class="attempts">
        Percobaan gagal: <?= $_SESSION['login_attempts'] ?? 0 ?> / 5
    </p>

    <div class="back-link">
        <a href="index.php">← Kembali ke Beranda</a>
    </div>
</div>
</body>
</html>
