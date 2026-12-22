// The inbox's service worker. A push carries only an item ID, encrypted to
// this device; the notification text is fixed here, so no private text ever
// travels in a push. Tapping it opens the inbox, which approves nothing by
// itself.
const ID = /^[0-9a-f-]{32,36}$/

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()))

self.addEventListener('push', (event) => {
  let item = ''
  try {
    const data = event.data ? event.data.json() : {}
    if (typeof data.item === 'string' && ID.test(data.item)) item = data.item
  } catch { /* an unreadable push still shows the generic notice */ }
  // One notification per item: a repeated push replaces it rather than adding one.
  event.waitUntil(self.registration.showNotification('Latch', {
    body: 'Something is waiting for you.',
    tag: item ? `item-${item}` : 'inbox',
    data: { item },
  }))
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  const item = event.notification.data && event.notification.data.item
  const target = new URL(item && ID.test(item) ? `/v1/inbox/#item=${item}` : '/v1/inbox/', self.location.origin)
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true })
    for (const client of open) {
      if (new URL(client.url).pathname.startsWith('/v1/inbox/')) {
        await client.focus()
        return client.navigate ? client.navigate(target.href) : undefined
      }
    }
    return self.clients.openWindow(target.href)
  })())
})
