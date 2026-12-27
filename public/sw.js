self.addEventListener('install', (e) => {
  self.skipWaiting();
});

self.addEventListener('activate', (e) => {
  e.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (e) => {
  // Пропускаем все запросы к серверу напрямую, чтобы чаты и посты всегда были свежими
  e.respondWith(fetch(e.request));
});