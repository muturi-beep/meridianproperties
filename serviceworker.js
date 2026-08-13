/**
 * Minimal service worker for PWA installability + faster repeat loads.
 *
 * Deliberately conservative: it only caches the static app shell (the HTML
 * pages, manifest, icons). It NEVER caches API responses (products,
 * payments, maintenance, auth, organizations, etc.) — those always go to
 * the network. Property-management data is exactly the kind of thing that
 * must never be served stale or from the wrong cached session, so this
 * trades a bit of offline capability for correctness.
 */
const CACHE_NAME = 'agency-shell-v1';
const SHELL_ASSETS = [
  'index.html',
  'dashboard.html',
  'analytics.html',
  'documents.html',
  'maintenance.html',
  'payments.html',
  'tenants.html',
  'manifest.json',
  'icon-192.png',
  'icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const { request } = event;

  // Only ever handle same-origin GET requests for the shell files above.
  // Everything else (API calls, POST/PUT/DELETE, cross-origin requests)
  // is left completely untouched and goes straight to the network.
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  const isShellAsset = SHELL_ASSETS.some((asset) => url.pathname.endsWith(asset));
  if (!isShellAsset) return;

  event.respondWith(
    fetch(request)
      .then((response) => {
        const clone = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
        return response;
      })
      .catch(() => caches.match(request))
  );
});