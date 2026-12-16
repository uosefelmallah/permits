/* Offline shell for the permit page: after one visit the page, its fonts and
   the names index open without a connection, and any card already opened stays
   readable at the gate. */
var VERSION = 'meeza-v5';
var SHELL = [
  './',
  './index.html',
  './style.css',
  './theme.css',
  './app2.js',
  './data/index.json',
  './fonts/cairo-arabic.woff2',
  './fonts/cairo-latin.woff2',
  './fonts/naskh-arabic.woff2'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(VERSION).then(function (cache) {
      return cache.addAll(SHELL);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.filter(function (k) { return k !== VERSION; }).map(function (k) {
        return caches.delete(k);
      }));
    }).then(function () {
      return self.clients.claim();
    })
  );
});

function cachePut(request, response) {
  if (!response || response.status !== 200 || response.type === 'opaque') return response;
  var copy = response.clone();
  caches.open(VERSION).then(function (cache) { cache.put(request, copy); });
  return response;
}

self.addEventListener('fetch', function (event) {
  var request = event.request;
  if (request.method !== 'GET') return;
  var url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  var isDocument = request.mode === 'navigate' || /\.html$/.test(url.pathname);
  var isData = url.pathname.indexOf('/data/') !== -1;

  /* Documents and data: network first, so a new deploy is picked up; the cached
     copy is the fallback when the phone has no connection. */
  if (isDocument || isData) {
    event.respondWith(
      fetch(request, { cache: 'reload' }).then(function (response) {
        return cachePut(request, response);
      }).catch(function () {
        return caches.match(request, { ignoreSearch: true }).then(function (hit) {
          if (hit) return hit;
          if (isDocument) return caches.match('./index.html');
          return Response.error();
        });
      })
    );
    return;
  }

  /* Styles, scripts, fonts: the exact URL first (each deploy stamps a new
     ?v=), so a new build is never masked by an older cache entry; the loose
     match is only the offline fallback. */
  event.respondWith(
    caches.match(request).then(function (exact) {
      if (exact) {
        fetch(request).then(function (response) {
          return cachePut(request, response);
        }).catch(function () {});
        return exact;
      }
      return fetch(request).then(function (response) {
        return cachePut(request, response);
      }).catch(function () {
        return caches.match(request, { ignoreSearch: true }).then(function (loose) {
          if (loose) return loose;
          return Response.error();
        });
      });
    })
  );
});
