type Post = <T>(path: string, data: object) => Promise<T>;

export function pushSettings(post: Post) {
  const settings = document.querySelector<HTMLDetailsElement>("#push-settings")!;
  const enable = document.querySelector<HTMLButtonElement>("#push-enable")!;
  const disable = document.querySelector<HTMLButtonElement>("#push-disable")!;
  const retry = document.querySelector<HTMLButtonElement>("#push-retry")!;
  const status = document.querySelector<HTMLElement>("#push-status")!;
  const state = document.querySelector<HTMLElement>("#push-state")!;
  const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  document.querySelector<HTMLElement>("#push-ios-help")!.hidden =
    !(/iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1));

  let alias: string | undefined;
  let busy = false;
  let checked = false;
  let loadFailed = false;
  let current: {
    registration: ServiceWorkerRegistration;
    subscription: PushSubscription | null;
    enabled: boolean;
    publicKey: string;
  } | undefined;

  function render(message = "") {
    const blocked = supported && Notification.permission === "denied";
    enable.hidden = !current || current.enabled || blocked;
    disable.hidden = !current?.subscription;
    retry.hidden = !loadFailed || busy;
    enable.disabled = disable.disabled = retry.disabled = busy;

    let label: string;
    let tone: string;
    if (!supported) {
      label = "Unavailable";
      tone = "muted";
    } else if (blocked) {
      label = "Blocked";
      tone = "error";
    } else if (busy) {
      label = "Checking";
      tone = "checking";
    } else if (current?.enabled) {
      label = "On";
      tone = "on";
    } else if (checked) {
      label = "Off";
      tone = "off";
    } else {
      label = "Unknown";
      tone = "muted";
    }
    state.textContent = label;
    state.dataset.state = tone;

    if (message) {
      status.textContent = message;
    } else if (!supported) {
      status.textContent = "This browser does not support Web Push notifications in its current mode.";
    } else if (blocked) {
      status.textContent = "Notifications are blocked in your browser settings. Allow notifications for this site to turn them on.";
    } else if (!current) {
      status.textContent = "";
    } else if (current.enabled) {
      status.textContent = "Notifications are on for this device.";
    } else if (Notification.permission === "granted") {
      status.textContent = "Your browser allows notifications, but this device is not registered for this inbox yet.";
    } else {
      status.textContent = "Notifications are off for this device.";
    }
  }

  async function prepare(allowRegister = settings.open) {
    const account = alias;
    if (!account || busy) return;
    if (!supported) {
      render();
      return;
    }
    busy = true;
    loadFailed = false;
    render("Checking notification settings...");
    let message = "";
    try {
      const existing = await navigator.serviceWorker.getRegistration();
      if (!existing && !allowRegister) {
        if (alias === account) checked = true;
        return;
      }
      if (!existing) await navigator.serviceWorker.register("/push-worker.js");
      const registration = await navigator.serviceWorker.ready;
      const subscription = await registration.pushManager.getSubscription();
      if (account !== alias) return;
      const result = await post<{ enabled: boolean; publicKey: string }>("push/status", {
        alias: account, endpoint: subscription?.endpoint,
      });
      if (account === alias) {
        current = { registration, subscription, ...result };
        checked = true;
      }
    } catch {
      loadFailed = true;
      message = "Could not check notification settings. Please try again.";
    } finally {
      busy = false;
      if (alias !== account || (!allowRegister && settings.open && !current && !loadFailed)) void prepare();
      else render(message);
    }
  }

  retry.addEventListener("click", () => { void prepare(true); });

  enable.addEventListener("click", async () => {
    const account = alias;
    const setup = current;
    if (!account || !setup || busy) return;
    busy = true;
    render("Enabling notifications...");
    let message = "";
    let subscription: PushSubscription | undefined;
    try {
      const permission = await Notification.requestPermission();
      if (account !== alias) return;
      if (permission !== "granted") {
        if (permission === "default") message = "Notification permission was not granted. Click Enable to try again.";
        return;
      }
      await setup.subscription?.unsubscribe();
      setup.subscription = null;
      const key = Uint8Array.from(atob(setup.publicKey.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      subscription = await setup.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
      if (account !== alias) {
        await subscription.unsubscribe();
        return;
      }
      await post("push/save", { alias: account, endpoint: subscription.endpoint });
      setup.subscription = subscription;
      setup.enabled = true;
    } catch (error) {
      await subscription?.unsubscribe().catch(() => undefined);
      message = error instanceof Error ? error.message : "Could not enable notifications on this device.";
    } finally {
      busy = false;
      if (alias === account) render(message);
      else void prepare();
    }
  });

  disable.addEventListener("click", async () => {
    const account = alias;
    const setup = current;
    const subscription = setup?.subscription;
    if (!account || !setup || !subscription || busy) return;
    busy = true;
    render("Turning off notifications...");
    let message = "Notifications are off for this device.";
    try {
      await post("push/delete", { alias: account, endpoint: subscription.endpoint });
      await subscription.unsubscribe();
      setup.subscription = null;
      setup.enabled = false;
    } catch {
      message = "Could not turn off notifications. Try again or block notifications in your browser settings.";
    } finally {
      busy = false;
      if (alias === account) render(message);
      else void prepare();
    }
  });

  settings.addEventListener("toggle", () => { if (settings.open) void prepare(true); });

  return (account?: string) => {
    settings.hidden = !account;
    if (account === alias) return;
    alias = account;
    current = undefined;
    checked = false;
    loadFailed = false;
    render();
    if (account) void prepare(false);
    else settings.open = false;
  };
}
