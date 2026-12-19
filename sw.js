/* The old offline shell belongs to the previous build. This worker clears
   itself out: it drops every cache it left behind, unregisters, and reloads
   any page that was being served from the cache. */
self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.map(function (k) { return caches.delete(k); }));
      })
      .then(function () { return self.registration.unregister(); })
      .then(function () { return self.clients.matchAll({ type: 'window' }); })
      .then(function (clients) {
        clients.forEach(function (c) {
          if (c.navigate) c.navigate(c.url).catch(function () {});
        });
      })
  );
});
