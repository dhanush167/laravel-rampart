<?php

use Dhanush167\ThreatDetection\Http\Controllers\AssetController;
use Dhanush167\ThreatDetection\Http\Controllers\DashboardController;
use Illuminate\Support\Facades\Route;

/*
 * Mounted by the service provider under dashboard.path, in the dashboard's
 * middleware group (`web` by default) followed by the viewThreatDetection check.
 */

Route::get('/', [DashboardController::class, 'index'])
    ->name('threat-detection.dashboard');

// The scripts the page needs, served by the package. Behind the same gate as the
// page, and limited by the controller to a fixed map of short names. No file
// extension in the URL, on purpose: see AssetController.
Route::get('assets/{name}', [AssetController::class, 'show'])
    ->where('name', '[A-Za-z0-9._-]+')
    ->name('threat-detection.asset');

// The dashboard's own data. Same endpoints as the REST API, but reached through
// the `web` group so that the session cookie that opened the page also
// authenticates the requests it makes.
Route::prefix('api')->group(__DIR__ . '/endpoints.php');
