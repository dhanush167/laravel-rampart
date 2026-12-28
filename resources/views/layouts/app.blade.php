<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>Threat Detection Dashboard</title>

    {{--
        Nothing here comes from a third party. The page that shows an
        administrator this application's security data must not run code from a
        CDN, whose compromise would execute in their session. Styles are
        compiled and inlined; the two scripts are served by this package from
        resources/dist (see THIRD_PARTY_NOTICES.md).
    --}}
    <style>@include('threat-detection::layouts.styles')</style>
    <script defer src="{{ \Dhanush167\ThreatDetection\Http\Controllers\AssetController::url('alpine') }}"></script>
    <script src="{{ \Dhanush167\ThreatDetection\Http\Controllers\AssetController::url('chart') }}"></script>
    @stack('head')
</head>
<body class="bg-gray-900 text-gray-100 min-h-screen">
    <nav class="bg-gray-800 border-b border-gray-700 px-6 py-3 flex items-center justify-between">
        <div class="flex items-center space-x-3">
            <svg class="w-7 h-7 text-red-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
            </svg>
            <span class="text-white text-lg font-semibold">Threat Detection</span>
        </div>
        <div class="text-sm text-gray-400">
            {{ config('app.name', 'Laravel') }} &mdash; Security Dashboard
        </div>
    </nav>
    <main class="max-w-7xl mx-auto p-6">
        @yield('content')
    </main>
</body>
</html>
