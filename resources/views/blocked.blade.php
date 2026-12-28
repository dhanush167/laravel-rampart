<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <title>{{ $message }}</title>
    <style>
        body { font: 16px/1.5 system-ui, sans-serif; color: #222; background: #f6f6f6; margin: 0; display: grid; min-height: 100vh; place-items: center; }
        main { max-width: 32rem; padding: 2rem; background: #fff; border: 1px solid #ddd; border-radius: 6px; margin: 1rem; }
        h1 { font-size: 1.25rem; margin: 0 0 .75rem; }
        p { margin: .5rem 0; }
        code { background: #f0f0f0; padding: .1rem .35rem; border-radius: 3px; }
        [data-reference] { color: #666; font-size: .875rem; margin-top: 1.25rem; }
    </style>
</head>
<body>
    <main>
        <h1>{{ $message }}</h1>
        @if (($status ?? 403) === 429)
            <p>You have sent too many requests. Please wait a little and try again. If you think this is a mistake, contact the site owner and quote the reference below.</p>
        @else
            <p>This request looks like an attack on this site, so it was not processed. If you think that is a mistake, contact the site owner and quote the reference below.</p>
        @endif
        <p data-reference>Reference: <code>{{ $requestId }}</code></p>
    </main>
</body>
</html>
