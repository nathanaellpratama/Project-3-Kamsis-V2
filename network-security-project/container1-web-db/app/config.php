<?php
// ============================================================
//  Application Configuration
// ============================================================

define('DB_HOST',     'localhost');
define('DB_NAME',     'webapp_db');
define('DB_USER',     'webapp_user');
define('DB_PASS',     'webapp_pass');
define('DB_CHARSET',  'utf8mb4');
define('APP_NAME',    'SecureLab WebApp');
define('APP_VERSION', '1.0.0');

// ── Session Config ────────────────────────────────────────────
ini_set('session.cookie_httponly', 1);
ini_set('session.use_strict_mode', 1);
ini_set('session.cookie_samesite', 'Strict');

// ── Database Connection ───────────────────────────────────────
function getDB(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
            $pdo = new PDO($dsn, DB_USER, DB_PASS, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]);
        } catch (PDOException $e) {
            http_response_code(503);
            die(json_encode(['error' => 'Database connection failed']));
        }
    }
    return $pdo;
}

// ── Sanitize input ────────────────────────────────────────────
function sanitize(string $input): string {
    return htmlspecialchars(strip_tags(trim($input)), ENT_QUOTES, 'UTF-8');
}

// ── Log security event ────────────────────────────────────────
function logSecurityEvent(string $type, string $ip, string $desc, string $severity = 'low'): void {
    try {
        $db = getDB();
        $stmt = $db->prepare(
            "INSERT INTO security_logs (event_type, source_ip, description, severity) VALUES (?,?,?,?)"
        );
        $stmt->execute([$type, $ip, $desc, $severity]);
    } catch (Exception $e) {
        // silent fail for logging
    }
}

// ── Get client IP ─────────────────────────────────────────────
function getClientIP(): string {
    $headers = ['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','HTTP_X_REAL_IP','REMOTE_ADDR'];
    foreach ($headers as $h) {
        if (!empty($_SERVER[$h])) {
            return filter_var(explode(',', $_SERVER[$h])[0], FILTER_VALIDATE_IP) ?: '0.0.0.0';
        }
    }
    return '0.0.0.0';
}
