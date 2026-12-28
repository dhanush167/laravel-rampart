<?php

use Illuminate\Http\Request;

// The load test's front controller. Local only: it is a benchmark, not an application.
if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(404);
    exit;
}

define('LARAVEL_START', microtime(true));

$app = require __DIR__ . '/../bootstrap/app.php';

$app->handleRequest(Request::capture());
