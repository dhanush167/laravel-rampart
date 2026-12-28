<?php

use Dhanush167\ThreatDetection\Http\Controllers\FirewallController;
use Dhanush167\ThreatDetection\Http\Controllers\ThreatLogController;
use Illuminate\Support\Facades\Route;

/*
 * The JSON endpoints, defined once and mounted twice by the service provider:
 *
 *   - under the dashboard's path, in the `web` group, for the dashboard's own
 *     requests (a session cookie, which the stateless `api` group cannot read);
 *   - under api.prefix, in the `api` group, for external clients, when the API
 *     is switched on.
 *
 * Neither group's prefix or middleware is set here. Whoever mounts this file
 * adds the `viewThreatDetection` check; the two write routes add
 * `manageThreatDetection` on top, since they switch a detection off.
 */

// {id} is numeric: the actions type it as int, so anything else
// failed with a TypeError — a 500 — instead of a 404.
Route::get('/threats', [ThreatLogController::class, 'index']);
Route::get('/threats/{id}', [ThreatLogController::class, 'show'])->whereNumber('id');

Route::get('/stats', [ThreatLogController::class, 'stats']);
Route::get('/summary', [ThreatLogController::class, 'summary']);
Route::get('/live-count', [ThreatLogController::class, 'liveCount']);

Route::get('/by-country', [ThreatLogController::class, 'byCountry']);
Route::get('/by-cloud-provider', [ThreatLogController::class, 'byCloudProvider']);
Route::get('/top-ips', [ThreatLogController::class, 'topIps']);
Route::get('/timeline', [ThreatLogController::class, 'timeline']);
Route::get('/ai-threats', [ThreatLogController::class, 'aiThreats']);

Route::get('/ip-stats', [ThreatLogController::class, 'ipStats']);
Route::get('/correlation', [ThreatLogController::class, 'correlation']);
Route::get('/export', [ThreatLogController::class, 'export']);

Route::get('/exclusion-rules', [ThreatLogController::class, 'exclusionRules']);

// The firewall's live state: mode, bans, traffic, and the feed of what it is doing.
Route::get('/firewall', [FirewallController::class, 'status']);
Route::get('/events', [FirewallController::class, 'events']);
Route::get('/stats/traffic', [FirewallController::class, 'traffic']);

// Writes switch detection OFF for everyone, which is a different privilege
// from reading the log.
Route::middleware('threat-detection.authorize:manage')->group(function () {
    Route::post('/threats/{id}/false-positive', [ThreatLogController::class, 'markFalsePositive'])->whereNumber('id');
    Route::delete('/exclusion-rules/{id}', [ThreatLogController::class, 'deleteExclusionRule'])->whereNumber('id');

    // These change what the firewall does to real visitors.
    Route::post('/bans/lift', [FirewallController::class, 'liftBan']);
    Route::post('/enforcement', [FirewallController::class, 'enforcement']);
});
