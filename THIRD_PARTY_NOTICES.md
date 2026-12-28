# Third-party notices

The dashboard ships these libraries, unmodified, in `resources/dist/`. They are
served by the package itself, so the dashboard makes no request to a CDN.

| File | Library | Version | Licence |
|---|---|---|---|
| `alpine.min.js` | [Alpine.js](https://alpinejs.dev) | 3.14.9 | MIT |
| `chart.umd.min.js` | [Chart.js](https://www.chartjs.org), which bundles [@kurkle/color](https://github.com/kurkle/color) 0.3.2 | 4.4.7 | MIT |

Each file is the exact build published on npm and mirrored by jsDelivr
(`alpinejs@3.14.9/dist/cdn.min.js` and `chart.js@4.4.7/dist/chart.umd.min.js`).
Their SHA-384 digests are checked by `tests/Feature/DashboardAssetsTest.php`, so a
changed file fails the build.

To upgrade one: download the new release, replace the file, update the version
and digest here and in that test, and run `composer check`.

## Alpine.js

MIT License. Copyright (c) Caleb Porzio and contributors.

## Chart.js

MIT License. Copyright (c) 2014-2024 Chart.js Contributors.

## @kurkle/color

MIT License. Copyright (c) 2018-2023 Jukka Kurkela.

---

The MIT License:

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
