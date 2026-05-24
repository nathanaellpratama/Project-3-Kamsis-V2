<?php
require_once 'config.php';
try {
    getDB()->query("SELECT 1");
    echo json_encode(['status' => 'ok', 'db' => 'connected', 'time' => date('c')]);
} catch (Exception $e) {
    http_response_code(503);
    echo json_encode(['status' => 'error', 'db' => 'disconnected']);
}
