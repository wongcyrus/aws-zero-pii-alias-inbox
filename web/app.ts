import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { pushSettings } from "./push.js";
import { createRealtimeClient, type RealtimeConfig, type RealtimeTokenResponse } from "./realtime.js";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
type Tone = "info" | "success" | "error";

function statusMessage(message: string, tone: Tone = "info") {
  const el = $("status");
  el.dataset.tone = tone;
  el.textContent = message;
}

const show = (id: string, value: boolean) => { $(id).hidden = !value; };
const verification = new URLSearchParams(location.hash.slice(1)).get("verify");
const resumeEmailSignIn = new URLSearchParams(location.search).get("signin") === "email";
if (location.hash) history.replaceState(null, "", "/");

let verificationToken = verification;
let signedIn = false;
let activeAlias: string | undefined;
let webPush = false;
let pending = false;
let inboxVersion = 0;
let schoolChallenge: { challenge: string; email: string } | null = null;
const otpCooldowns = new Map<string, number>();
let sendingSchoolCode = false;
let emailCaptchaRequired = false;
let emailCaptchaReady = false;
let checkingEmailCaptcha = false;
let emailFormWasShown = resumeEmailSignIn;
const copyTimers = new WeakMap<HTMLButtonElement, number>();

class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}
class CaptchaRequired extends Error {}

function describeError(error: unknown, context: "passkey" | "general" = "general"): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) {
    if (error.name === "NotAllowedError" || error.name === "AbortError") {
      return "Passkey prompt was cancelled or timed out. Try again when ready.";
    }
    if (error.name === "InvalidStateError") {
      return "This device already has a passkey saved for this inbox.";
    }
    if (error.name === "NotSupportedError" || error.name === "SecurityError") {
      return "Passkeys are not supported on this device or browser. Try a device with a screen lock, or sign in with an email code.";
    }
    if (error instanceof TypeError) {
      return "Could not reach the server. Check your internet connection and try again.";
    }
  }
  return context === "passkey"
    ? "Could not complete passkey setup or sign-in. Try again on a device with a screen lock and passkey support."
    : "Something went wrong. Please try again.";
}

async function copyText(text: string, button: HTMLButtonElement, announcement: string) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    const original = button.dataset.label ?? button.textContent ?? "Copy";
    button.dataset.label = original;
    button.textContent = "Copied!";
    button.dataset.copied = "true";
    const existing = copyTimers.get(button);
    if (existing) clearTimeout(existing);
    copyTimers.set(button, window.setTimeout(() => {
      button.textContent = original;
      delete button.dataset.copied;
      copyTimers.delete(button);
    }, 2000));
    statusMessage(announcement, "success");
  } catch {
    statusMessage("Could not copy automatically. Select the text and copy it manually.", "error");
  }
}

function updateEmailCodeStep() {
  const needsCaptcha = emailCaptchaRequired && !emailCaptchaReady;
  const hasChallenge = schoolChallenge !== null;
  emailFormWasShown ||= !needsCaptcha;
  show("email-code-captcha", needsCaptcha);
  show("school-otp-send", !hasChallenge && emailFormWasShown);
  show("otp-email-next", !hasChallenge && !needsCaptcha);
  show("school-otp-check", hasChallenge);
  if (schoolChallenge) $("otp-target-email").textContent = schoolChallenge.email;
  updateOtpButtons();
}

function cooldownRemaining(email: string, nowMs: number) {
  return Math.max(0, Math.ceil(((otpCooldowns.get(email) ?? nowMs) - nowMs) / 1000));
}

function updateOtpButtons() {
  const time = Date.now();
  for (const [email, until] of otpCooldowns) {
    if (until <= time) otpCooldowns.delete(email);
  }
  const needsCaptcha = emailCaptchaRequired && !emailCaptchaReady;

  const inputEmail = $<HTMLInputElement>("otp-email").value.trim().toLowerCase();
  const sendRemaining = cooldownRemaining(inputEmail, time);
  const sendButton = $<HTMLButtonElement>("otp-send");
  sendButton.disabled = sendingSchoolCode || needsCaptcha || sendRemaining > 0;
  const sendLabel = sendingSchoolCode ? "Sending..."
    : needsCaptcha ? "Complete verification first"
    : sendRemaining > 0 ? `Send again in ${sendRemaining}s`
    : "Send sign-in code";
  if (sendButton.textContent !== sendLabel) sendButton.textContent = sendLabel;

  const resendButton = $<HTMLButtonElement>("otp-resend");
  const targetEmail = schoolChallenge?.email ?? inputEmail;
  const resendRemaining = cooldownRemaining(targetEmail, time);
  resendButton.disabled = sendingSchoolCode || needsCaptcha || resendRemaining > 0;
  const resendLabel = sendingSchoolCode ? "Sending..."
    : needsCaptcha ? "Complete verification first"
    : resendRemaining > 0 ? `Resend in ${resendRemaining}s`
    : "Resend code";
  if (resendButton.textContent !== resendLabel) resendButton.textContent = resendLabel;
}

async function checkEmailCaptcha(manual = false) {
  if (!emailCaptchaRequired || emailCaptchaReady || checkingEmailCaptcha || signedIn ||
      verificationToken || !$<HTMLDetailsElement>("school-otp").open) return;
  checkingEmailCaptcha = true;
  try {
    const response = await fetch("/captcha.html", {
      headers: { accept: "application/json" }, credentials: "same-origin", cache: "no-store",
    });
    if (response.ok) {
      emailCaptchaReady = true;
      updateEmailCodeStep();
      statusMessage("");
      if (!signedIn && !verificationToken && $<HTMLDetailsElement>("school-otp").open) {
        $(schoolChallenge ? "school-code" : "otp-email").focus();
      }
    } else if (manual) {
      statusMessage(response.status === 405
        ? "Verification is not complete yet. Finish the CAPTCHA in the other tab and return here."
        : "Could not check verification. Try again.", "error");
    }
  } catch {
    if (manual) statusMessage("Could not check verification. Check your connection and try again.", "error");
  } finally { checkingEmailCaptcha = false; }
}

async function request<T>(path: string, data?: object): Promise<T> {
  const response = await fetch(`/api/${path}`, {
    credentials: "same-origin", cache: "no-store",
    ...(data ? { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data) } : {}),
  });
  if (response.status === 405 && response.headers.get("x-amzn-waf-action") === "captcha") throw new CaptchaRequired();
  let result: Record<string, unknown> = {};
  try {
    result = await response.json() as Record<string, unknown>;
  } catch {
    if (!response.ok) throw new ApiError(response.status, "The server returned an unexpected response. Please try again.");
    throw new Error("Invalid server response");
  }
  if (!response.ok) throw new ApiError(response.status, typeof result.error === "string" ? result.error : "Request failed.");
  return result as T;
}

const updatePush = pushSettings(request);
const realtime = createRealtimeClient({
  fetchToken: () => request<RealtimeTokenResponse>("realtime/token", {}),
  onNewMail: () => { if (signedIn) void refresh(); },
});

function triggerButton(event: Event): HTMLButtonElement | null {
  if (event instanceof SubmitEvent && event.submitter instanceof HTMLButtonElement) return event.submitter;
  if (event.currentTarget instanceof HTMLButtonElement) return event.currentTarget;
  if (event.currentTarget instanceof HTMLFormElement) return event.currentTarget.querySelector<HTMLButtonElement>('button[type="submit"]');
  return null;
}

function action(work: (event: Event) => Promise<void>, context: "passkey" | "general" = "general") {
  return async (event: Event) => {
    event.preventDefault();
    if (pending) return;
    pending = true;
    inboxVersion++;
    statusMessage("");
    show("human-check", false);
    const button = triggerButton(event);
    const wasDisabled = button?.disabled ?? false;
    if (button) {
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
    }
    try {
      await work(event);
    } catch (error) {
      if (error instanceof CaptchaRequired) {
        statusMessage("Please complete the security check before continuing.", "error");
        show("human-check", true);
        $("human-check").querySelector("a")?.focus();
      } else {
        statusMessage(describeError(error, context), "error");
      }
    } finally {
      pending = false;
      if (button) {
        button.removeAttribute("aria-busy");
        if (button.id !== "otp-send" && button.id !== "otp-resend") button.disabled = wasDisabled;
      }
      updateOtpButtons();
    }
  };
}

function resetCodeVisibility() {
  const input = $<HTMLInputElement>("code");
  const toggle = $<HTMLButtonElement>("toggle-code");
  input.type = "password";
  toggle.setAttribute("aria-pressed", "false");
  toggle.textContent = "Show";
}

function view(alias?: string, recoveryCode?: string) {
  activeAlias = alias;
  updatePush(webPush ? alias : undefined);
  signedIn = Boolean(alias);
  if (signedIn) realtime.start();
  else realtime.stop();
  show("sign-out", signedIn);
  show("signed-out", !signedIn && !verificationToken);
  show("verification", Boolean(verificationToken));
  show("signed-in", signedIn);
  $("alias").textContent = alias ?? "";
  if (recoveryCode !== undefined || !alias) {
    $("recovery-value").textContent = recoveryCode ?? "";
    show("recovery", Boolean(recoveryCode));
  }
  if (!alias) {
    activeAliases = [];
    latestMessages = [];
    selectedSystemFilter = null;
    $("alias-list").replaceChildren();
    delete $("alias-list").dataset.signature;
    $("system-filters").replaceChildren();
    show("system-filters", false);
    show("alias-single", true);
    show("alias-list", false);
    $("messages").replaceChildren();
    $<HTMLDetailsElement>("passkey-settings").open = false;
    $<HTMLDetailsElement>("alias-copy-settings").open = false;
    $<HTMLInputElement>("copy-email").value = "";
  } else {
    resetCodeVisibility();
  }
}

type SystemAliasView = {
  system: string;
  label: string;
  address: string;
  previous?: { address: string; expiresAt: number };
};

type InboxMessage = {
  sk: string; label: string; system?: string; recipient?: string; retiring?: boolean;
  code?: string; link?: string; expiresAt: number;
  subject?: string; body?: string; bodyTruncated?: boolean;
};

type Inbox = {
  alias: string;
  aliases?: SystemAliasView[];
  messages: InboxMessage[];
  canAddPasskey: boolean;
  hasPasskey?: boolean;
};

let activeAliases: SystemAliasView[] = [];
let latestMessages: InboxMessage[] = [];
let selectedSystemFilter: string | null = null;

const shortDate = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const receivedTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function formatGraceRemaining(expiresAt: number, nowMs = Date.now()) {
  const seconds = Math.max(0, Math.ceil((expiresAt * 1000 - nowMs) / 1000));
  if (seconds < 3600) return `${Math.max(1, Math.ceil(seconds / 60))}m left`;
  if (seconds < 86400) return `${Math.ceil(seconds / 3600)}h left`;
  const days = Math.ceil(seconds / 86400);
  return `${days} ${days === 1 ? "day" : "days"} left`;
}

function shortAlias(address: string) {
  const local = address.split("@", 1)[0] ?? address;
  const parts = local.split("-");
  return parts.length > 2 ? `${parts[0]}-${parts[1]}-…` : local;
}

function renderAliases(aliases: SystemAliasView[], primary?: string) {
  activeAliases = aliases;
  const multiOrRotating = aliases.length > 1 || aliases.some((item) => Boolean(item.previous));
  $("alias").textContent = aliases[0]?.address ?? primary ?? "";
  $("alias-heading").textContent = aliases.length > 1 ? "Your system aliases" : "Your alias address";
  $("alias-subtitle").textContent = aliases.length > 1
    ? "Copy the matching address for each system. Aliases are managed by your administrator—never reuse one across systems."
    : "Give this address to outside services instead of your usual email.";
  $("alias-copy-label").textContent = aliases.length > 1 ? "Email me my aliases" : "Email me my alias";

  show("alias-single", !multiOrRotating);
  show("alias-list", multiOrRotating);
  if (!multiOrRotating) {
    $("alias-list").replaceChildren();
    return;
  }

  const container = $("alias-list");
  const sorted = [...aliases].sort((a, b) => Number(Boolean(b.previous)) - Number(Boolean(a.previous)));
  const signature = JSON.stringify(sorted.map(({ system, label, address, previous }) => [system, label, address, previous?.address, previous?.expiresAt]));
  if (container.dataset.signature === signature) return;
  container.dataset.signature = signature;

  const cards = sorted.map((item) => {
    const row = document.createElement("div");
    row.className = item.previous ? "system-row system-row-rotating" : "system-row";
    row.dataset.system = item.system;

    const header = document.createElement("div");
    header.className = "system-row-header";
    const name = document.createElement("span");
    name.className = "system-name";
    name.textContent = item.label;
    const pill = document.createElement("span");
    if (item.previous) {
      pill.className = "pill pill-warning";
      pill.textContent = `Rotation in progress · ${formatGraceRemaining(item.previous.expiresAt)}`;
    } else {
      pill.className = "pill";
      pill.dataset.state = "on";
      pill.textContent = "Active";
    }
    header.append(name, pill);
    row.append(header);

    if (item.previous) {
      const deadline = shortDate.format(new Date(item.previous.expiresAt * 1000));
      const note = document.createElement("p");
      note.className = "hint";
      note.textContent = `Update your email on ${item.label} before ${deadline}. Verification emails sent to either address arrive below until then.`;
      row.append(note);
    }

    const currentBox = document.createElement("div");
    currentBox.className = "alias-inline";
    const currentCol = document.createElement("div");
    currentCol.className = "alias-col";
    if (item.previous) {
      const role = document.createElement("span");
      role.className = "alias-role";
      role.textContent = "New address (use this now)";
      currentCol.append(role);
    }
    const currentValue = document.createElement("p");
    currentValue.className = "alias-value";
    currentValue.textContent = item.address;
    currentCol.append(currentValue);
    const copyNew = document.createElement("button");
    copyNew.type = "button";
    copyNew.className = "btn btn-primary btn-sm";
    copyNew.textContent = item.previous ? "Copy new" : "Copy address";
    copyNew.addEventListener("click", () => { void copyText(item.address, copyNew, `${item.label} alias copied.`); });
    currentBox.append(currentCol, copyNew);
    row.append(currentBox);

    if (item.previous) {
      const prev = item.previous;
      const deadline = shortDate.format(new Date(prev.expiresAt * 1000));
      const oldBox = document.createElement("div");
      oldBox.className = "alias-inline alias-inline-retiring";
      const oldCol = document.createElement("div");
      oldCol.className = "alias-col";
      const role = document.createElement("span");
      role.className = "alias-role";
      role.textContent = `Previous address · retires ${deadline}`;
      const oldValue = document.createElement("p");
      oldValue.className = "alias-value";
      oldValue.textContent = prev.address;
      oldCol.append(role, oldValue);
      const copyOld = document.createElement("button");
      copyOld.type = "button";
      copyOld.className = "btn btn-secondary btn-sm";
      copyOld.textContent = "Copy old";
      copyOld.addEventListener("click", () => { void copyText(prev.address, copyOld, `Previous ${item.label} alias copied.`); });
      oldBox.append(oldCol, copyOld);
      row.append(oldBox);
    }

    return row;
  });
  container.replaceChildren(...cards);
}

function renderSystemFilters(live: InboxMessage[]) {
  const bar = $("system-filters");
  if (activeAliases.length <= 1) {
    selectedSystemFilter = null;
    show("system-filters", false);
    bar.replaceChildren();
    return;
  }
  if (selectedSystemFilter && !activeAliases.some((item) => item.system === selectedSystemFilter)) {
    selectedSystemFilter = null;
  }
  show("system-filters", true);
  const buttons: HTMLButtonElement[] = [];
  const makeChip = (id: string | null, label: string, count: number) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "filter-chip";
    btn.setAttribute("aria-pressed", String(selectedSystemFilter === id));
    btn.textContent = count > 0 ? `${label} (${count})` : label;
    btn.addEventListener("click", () => {
      selectedSystemFilter = id;
      renderMessages(latestMessages, true);
    });
    return btn;
  };
  buttons.push(makeChip(null, "All", live.length));
  for (const alias of activeAliases) {
    const count = live.filter((msg) => msg.system === alias.system).length;
    buttons.push(makeChip(alias.system, alias.label, count));
  }
  bar.replaceChildren(...buttons);
}

function formatExpiry(expiresAt: number, nowMs = Date.now()) {
  const seconds = Math.max(0, Math.ceil((expiresAt * 1000 - nowMs) / 1000));
  if (seconds < 60) return `Expires in ${seconds}s`;
  const minutes = Math.ceil(seconds / 60);
  return `Expires in ${minutes}m`;
}

function updateExpiryLabels() {
  const nowMs = Date.now();
  for (const row of $("messages").querySelectorAll<HTMLElement>("article[data-expires]")) {
    const expiresAt = Number(row.dataset.expires);
    if (expiresAt * 1000 <= nowMs) {
      row.remove();
      continue;
    }
    const badge = row.querySelector<HTMLElement>(".expiry-pill");
    if (badge) {
      const text = formatExpiry(expiresAt, nowMs);
      if (badge.textContent !== text) badge.textContent = text;
      badge.dataset.urgent = expiresAt * 1000 - nowMs <= 120_000 ? "true" : "false";
    }
  }
  show("empty", !$("messages").childElementCount);
}

function renderMessages(messages: Inbox["messages"], forceRender = false) {
  latestMessages = messages;
  const container = $("messages");
  const nowMs = Date.now();
  const allLive = messages.filter(({ expiresAt }) => expiresAt * 1000 > nowMs);
  renderSystemFilters(allLive);
  const live = selectedSystemFilter
    ? allLive.filter((message) => message.system === selectedSystemFilter)
    : allLive;
  show("empty", live.length === 0);
  if (!forceRender && container.childElementCount === live.length &&
      live.every(({ sk }, index) => (container.children[index] as HTMLElement).dataset.key === sk)) {
    updateExpiryLabels();
    return;
  }
  const showRecipient = activeAliases.length > 1 || activeAliases.some((item) => Boolean(item.previous));
  const rows = live.map((message) => {
    const row = document.createElement("article");
    row.className = "mail-message";
    row.dataset.key = message.sk;
    row.dataset.expires = String(message.expiresAt);
    if (message.system) row.dataset.system = message.system;

    const header = document.createElement("div");
    header.className = "mail-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "mail-title-wrap";
    const title = document.createElement("h3");
    title.dir = "auto";
    title.textContent = message.subject || "Verification message";

    const meta = document.createElement("p");
    meta.className = "mail-meta";
    meta.append(`From: ${message.label}`);
    if (showRecipient && message.recipient) {
      meta.append(` · To: ${shortAlias(message.recipient)}`);
    }
    const received = new Date(Number(message.sk.split("#", 1)[0]) * 1000);
    if (Number.isFinite(received.getTime())) {
      const time = document.createElement("time");
      time.dateTime = received.toISOString();
      time.textContent = receivedTime.format(received);
      meta.append(" · ", time);
    }
    titleWrap.append(title, meta);

    const badges = document.createElement("div");
    badges.className = "mail-badges";
    if (message.retiring) {
      const retiringBadge = document.createElement("span");
      retiringBadge.className = "pill pill-warning";
      retiringBadge.textContent = "Retiring address";
      badges.append(retiringBadge);
    }
    const expiry = document.createElement("span");
    expiry.className = "pill expiry-pill";
    expiry.textContent = formatExpiry(message.expiresAt, nowMs);
    expiry.dataset.urgent = message.expiresAt * 1000 - nowMs <= 120_000 ? "true" : "false";
    badges.append(expiry);
    header.append(titleWrap, badges);
    row.append(header);

    const actions = document.createElement("div");
    actions.className = "mail-actions";

    if (message.code) {
      const codeGroup = document.createElement("div");
      codeGroup.className = "code-pill";
      const code = document.createElement("code");
      code.className = "extracted-code";
      code.textContent = message.code;
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-primary btn-sm copy-code-btn";
      copyBtn.textContent = "Copy code";
      const codeValue = message.code;
      copyBtn.addEventListener("click", () => { void copyText(codeValue, copyBtn, "Verification code copied."); });
      codeGroup.append(code, copyBtn);
      actions.append(codeGroup);
    }

    if (message.link) {
      try {
        const url = new URL(message.link);
        if (url.protocol === "https:") {
          const link = document.createElement("a");
          link.className = "btn btn-secondary btn-sm";
          link.href = url.href;
          link.textContent = `Open verified link (${url.hostname})`;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          actions.append(link);
        }
      } catch { /* ignore malformed URL */ }
    }

    if (actions.childElementCount > 0) row.append(actions);

    if (message.body) {
      const body = document.createElement("p");
      body.className = "mail-body";
      body.dir = "auto";
      body.textContent = message.body;
      row.append(body);
    }
    if (message.bodyTruncated) {
      const note = document.createElement("p");
      note.className = "mail-note";
      note.textContent = "The rest of this message was omitted because it was too long.";
      row.append(note);
    }
    return row;
  });
  container.replaceChildren(...rows);
}

function updatePasskeySettings(canAddPasskey: boolean, hasPasskey = true) {
  const button = $<HTMLButtonElement>("add-passkey");
  const help = $("passkey-help");
  show("add-passkey", canAddPasskey);
  if (canAddPasskey && !hasPasskey) {
    button.textContent = "Set up a passkey";
    help.textContent = "Create a passkey for faster sign-in on this device without needing email codes.";
  } else if (canAddPasskey) {
    button.textContent = "Add a backup passkey";
    help.textContent = "Add another device or password manager as a backup passkey.";
  } else {
    help.textContent = "Sign in with an existing passkey to add a backup passkey.";
  }
}

async function refresh(force = false, manual = false) {
  if (verificationToken || (pending && !force)) return;
  const version = ++inboxVersion;
  const refreshBtn = $<HTMLButtonElement>("refresh-inbox");
  if (manual) {
    refreshBtn.disabled = true;
    refreshBtn.textContent = "Refreshing...";
  }
  try {
    const { alias, aliases, messages, canAddPasskey, hasPasskey } = await request<Inbox>("inbox");
    if (version !== inboxVersion) return;
    view(alias);
    renderAliases(aliases ?? [], alias);
    updatePasskeySettings(canAddPasskey, hasPasskey ?? true);
    renderMessages(messages);
    if (manual) statusMessage("Inbox updated.", "info");
  } catch (error) {
    if (version !== inboxVersion) return;
    if (error instanceof ApiError && error.status === 401) view();
    else statusMessage("Could not refresh the inbox.", "error");
  } finally {
    if (manual) {
      refreshBtn.disabled = false;
      refreshBtn.textContent = "Refresh";
    }
  }
}

async function register(data: { token: string; email: string } | { purpose: "code-recovery"; token: string } | { purpose: "add" }) {
  const { ceremony, options } = await request<{ ceremony: string; options: PublicKeyCredentialCreationOptionsJSON }>("passkey/register/start", data);
  const response = await startRegistration({ optionsJSON: options });
  const { alias, recoveryCode, aliasCopy } = await request<{
    alias: string; recoveryCode?: string; aliasCopy?: "sent" | "throttled" | "failed";
  }>("passkey/register/finish", { ceremony, response, ...("email" in data ? { email: data.email } : {}) });
  verificationToken = null;
  view(alias, recoveryCode);
  await refresh(true);
  if (aliasCopy === "sent") statusMessage("Passkey ready. A copy of your alias was sent to your invited email address.", "success");
  else if (aliasCopy === "failed" || aliasCopy === "throttled") {
    statusMessage("Your passkey is ready. If you haven't received a copy, use the email option in Settings.", "info");
  } else if (recoveryCode) {
    statusMessage("Passkey ready. Save your recovery code below.", "success");
  }
  return Boolean(recoveryCode);
}

async function sendEmailCode(email: string) {
  if (emailCaptchaRequired && !emailCaptchaReady) return;
  if ((otpCooldowns.get(email) ?? 0) > Date.now()) {
    updateOtpButtons();
    return;
  }
  sendingSchoolCode = true;
  updateOtpButtons();
  try {
    const { challenge, message } = await request<{ challenge: string; message: string }>("email-code/start", { email });
    otpCooldowns.set(email, Date.now() + 60000);
    schoolChallenge = { challenge, email };
    $<HTMLInputElement>("school-code").value = "";
    updateEmailCodeStep();
    $<HTMLInputElement>("school-code").focus();
    statusMessage(message, "info");
  } catch (error) {
    if (!(error instanceof CaptchaRequired)) throw error;
    emailCaptchaRequired = true;
    emailCaptchaReady = false;
    updateEmailCodeStep();
    statusMessage("Complete the verification before requesting a code.", "error");
    $("email-code-verify").focus();
  } finally {
    sendingSchoolCode = false;
    updateOtpButtons();
  }
}

$("school-recovery").addEventListener("submit", action(async () => {
  const field = $<HTMLInputElement>("school-email");
  const { message } = await request<{ message: string }>("email/start", { email: field.value, purpose: "email-recovery" });
  field.value = "";
  statusMessage(message, "info");
}));

$("school-otp-send").addEventListener("submit", action(async () => {
  const field = $<HTMLInputElement>("otp-email");
  const email = field.value.trim().toLowerCase();
  if (!email) return;
  await sendEmailCode(email);
}));

$("otp-resend").addEventListener("click", action(async () => {
  const email = schoolChallenge?.email ?? $<HTMLInputElement>("otp-email").value.trim().toLowerCase();
  if (!email) return;
  await sendEmailCode(email);
}));

$("otp-change-email").addEventListener("click", () => {
  schoolChallenge = null;
  $<HTMLInputElement>("school-code").value = "";
  statusMessage("");
  updateEmailCodeStep();
  $("otp-email").focus();
});

$("otp-email").addEventListener("input", updateOtpButtons);
$("school-otp").addEventListener("toggle", () => {
  if ($<HTMLDetailsElement>("school-otp").open) void checkEmailCaptcha();
});
$("email-code-verify").addEventListener("click", () => { show("email-code-captcha-recheck", true); });
$("email-code-captcha-recheck").addEventListener("click", () => { void checkEmailCaptcha(true); });
window.addEventListener("focus", () => { void checkEmailCaptcha(); });

$("school-otp-check").addEventListener("submit", action(async () => {
  if (!schoolChallenge) return;
  const field = $<HTMLInputElement>("school-code");
  const { alias, aliasCopy } = await request<{ alias: string; aliasCopy?: string }>("email-code/finish", {
    challenge: schoolChallenge.challenge, email: schoolChallenge.email, code: field.value.trim(),
  });
  field.value = "";
  $<HTMLInputElement>("otp-email").value = "";
  schoolChallenge = null;
  verificationToken = null;
  updateEmailCodeStep();
  view(alias);
  await refresh(true);
  if (aliasCopy === "sent") statusMessage("A copy of your alias was sent to your invited email address.", "success");
}));

$("invitation-otp").addEventListener("click", () => {
  verificationToken = null;
  const field = $<HTMLInputElement>("verification-email");
  $<HTMLInputElement>("otp-email").value = field.value;
  field.value = "";
  schoolChallenge = null;
  statusMessage("");
  view();
  updateEmailCodeStep();
  $<HTMLDetailsElement>("school-otp").open = true;
  $(emailCaptchaRequired && !emailCaptchaReady ? "email-code-verify" : "otp-email").focus();
});

$("verification-cancel").addEventListener("click", () => {
  verificationToken = null;
  $<HTMLInputElement>("verification-email").value = "";
  statusMessage("");
  view();
  $("sign-in").focus();
});

$("toggle-code").addEventListener("click", () => {
  const input = $<HTMLInputElement>("code");
  const toggle = $<HTMLButtonElement>("toggle-code");
  const visible = input.type === "text";
  input.type = visible ? "password" : "text";
  toggle.setAttribute("aria-pressed", String(!visible));
  toggle.textContent = visible ? "Show" : "Hide";
  input.focus();
});

$("code-form").addEventListener("submit", action(async () => {
  const field = $<HTMLInputElement>("code");
  const token = field.value.trim();
  field.value = "";
  resetCodeVisibility();
  await register({ purpose: "code-recovery", token });
}, "passkey"));

$("finish-verification").addEventListener("submit", action(async () => {
  const field = $<HTMLInputElement>("verification-email");
  if (verificationToken) {
    await register({ token: verificationToken, email: field.value });
    field.value = "";
  }
}, "passkey"));

$("add-passkey").addEventListener("click", action(async () => {
  const receivedRecovery = await register({ purpose: "add" });
  if (!receivedRecovery) statusMessage("Backup passkey added.", "success");
}, "passkey"));

$("sign-in").addEventListener("click", action(async () => {
  const { ceremony, options } = await request<{ ceremony: string; options: PublicKeyCredentialRequestOptionsJSON }>("passkey/login/start", {});
  const response = await startAuthentication({ optionsJSON: options });
  const { alias } = await request<{ alias: string }>("passkey/login/finish", { ceremony, response });
  view(alias);
  await refresh(true);
}, "passkey"));

$("sign-out").addEventListener("click", action(async () => {
  await request("logout", {});
  schoolChallenge = null;
  updateEmailCodeStep();
  view();
  statusMessage("You have signed out.", "info");
}));

$("refresh-inbox").addEventListener("click", () => { void refresh(false, true); });

$("copy-address").addEventListener("click", () => {
  void copyText($("alias").textContent ?? "", $<HTMLButtonElement>("copy-address"), "Alias address copied.");
});

$("copy-concierge").addEventListener("click", () => {
  void copyText($("concierge-address").textContent ?? "", $<HTMLButtonElement>("copy-concierge"), "Email assistant address copied.");
});

$("address-copy").addEventListener("submit", action(async () => {
  const field = $<HTMLInputElement>("copy-email");
  const email = field.value;
  field.value = "";
  const { message } = await request<{ message: string }>("email/alias", { email });
  statusMessage(message, "success");
}));

$("copy-recovery").addEventListener("click", () => {
  void copyText($("recovery-value").textContent ?? "", $<HTMLButtonElement>("copy-recovery"), "Recovery code copied.");
});

$("hide-recovery").addEventListener("click", () => {
  $("recovery-value").textContent = "";
  show("recovery", false);
});

view();
if (!verificationToken) void refresh();
void request<{
  emailRecovery: boolean;
  schoolEmailOtp: boolean;
  captchaProtection: boolean;
  webPush?: boolean;
  conciergeAddress?: string;
  realtime?: RealtimeConfig;
}>("config").then(({
  emailRecovery, schoolEmailOtp, captchaProtection, webPush: notifications, conciergeAddress, realtime: realtimeConfig,
}) => {
  realtime.configure(realtimeConfig);
  show("school-recovery", emailRecovery);
  show("school-otp", schoolEmailOtp);
  show("email-signin-divider", schoolEmailOtp);
  if (conciergeAddress) {
    $("concierge-address").textContent = conciergeAddress;
    $<HTMLAnchorElement>("mailto-concierge").href =
      `mailto:${encodeURIComponent(conciergeAddress)}?subject=${encodeURIComponent("My aliases and recent codes")}`;
    show("email-concierge", true);
  } else {
    show("email-concierge", false);
  }
  emailCaptchaRequired = captchaProtection;
  updateEmailCodeStep();
  if (schoolEmailOtp && resumeEmailSignIn && !verificationToken && !signedIn) {
    $<HTMLDetailsElement>("school-otp").open = true;
    if (emailCaptchaRequired) void checkEmailCaptcha();
    else $("otp-email").focus();
  }
  show("invitation-otp", schoolEmailOtp);
  webPush = Boolean(notifications);
  updatePush(webPush ? activeAlias : undefined);
}).catch(() => {});

setInterval(() => {
  updateOtpButtons();
  if (signedIn) updateExpiryLabels();
}, 1000);
document.addEventListener("visibilitychange", () => {
  realtime.onVisibilityChange();
  if (document.hidden) return;
  if (signedIn) void refresh();
  else void checkEmailCaptcha();
});
