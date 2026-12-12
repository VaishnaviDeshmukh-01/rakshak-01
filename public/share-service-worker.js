self.addEventListener('install', event => {
  event.waitUntil(self.skipWaiting())
})

self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim())
})

self.addEventListener('fetch', event => {
  const requestUrl = new URL(event.request.url)
  if (event.request.method !== 'POST' || requestUrl.pathname !== '/share') return

  event.respondWith((async () => {
    const form = await event.request.formData()
    const shared = new URLSearchParams()
    for (const key of ['title', 'text', 'url']) {
      const value = form.get(key)
      if (typeof value === 'string' && value.trim()) shared.set(key, value.trim())
    }
    const fragmentTarget = new URL(`/share#${shared.toString()}`, self.location.origin)
    return Response.redirect(fragmentTarget.href, 303)
  })())
})
