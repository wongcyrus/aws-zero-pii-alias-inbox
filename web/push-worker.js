self.addEventListener("push", (event) => {
  event.waitUntil(self.registration.showNotification("New mail in your Alias Inbox", {
    body: "Open your inbox to view it.",
    icon: "/logo.svg",
    tag: "alias-inbox",
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    const url = new URL("/", self.location.origin).href;
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const inbox = windows.find((client) => client.url === url);
    if (inbox) return inbox.focus();
    return self.clients.openWindow(url);
  })());
});
