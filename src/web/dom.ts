type Child = Node | string | null | undefined | false;
type Attrs = Record<string, string | number | boolean | ((e: Event) => void) | undefined>;

/** Tiny hyperscript. Text is always set via text nodes, never innerHTML, so vault data cannot inject markup. */
export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

export function clear(el: Element) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function download(name: string, content: string, type = "application/x-pem-file") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

let toastTimer: number | undefined;
export function toast(msg: string, kind: "ok" | "err" = "ok") {
  let el = document.getElementById("toast");
  if (!el) {
    el = h("div", { id: "toast", role: "status", "aria-live": "polite" });
    document.body.append(el);
  }
  el.textContent = msg;
  el.className = "show " + kind;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => (el!.className = ""), 4000);
}

/** Copies, then wipes the clipboard after 30s if it still holds our value. */
export async function copySecret(value: string, label: string) {
  await navigator.clipboard.writeText(value);
  toast(`${label} copied. Clipboard clears in 30s.`);
  setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === value) await navigator.clipboard.writeText("");
    } catch {
      await navigator.clipboard.writeText("").catch(() => undefined);
    }
  }, 30_000);
}

/** Live activity feed: tells the user what just happened to their data and keys. */
export function feed(msg: string, kind: "enclave" | "seal" | "wait" | "info" = "info", ttlMs = 6000) {
  let box = document.getElementById("feed");
  if (!box) {
    box = h("div", { id: "feed", "aria-live": "polite" });
    document.body.append(box);
  }
  const ev = h("div", { class: `ev ${kind}` }, msg);
  box.append(ev);
  while (box.children.length > 4) box.firstChild?.remove();
  window.setTimeout(() => ev.remove(), ttlMs);
  return ev;
}

export function avatar(title: string): HTMLElement {
  let hash = 0;
  for (const c of title) hash = (hash * 31 + c.charCodeAt(0)) >>> 0;
  const el = h("div", { class: "avatar", "aria-hidden": "true" }, (title.trim()[0] ?? "?").toUpperCase());
  el.setAttribute("style", `background:hsl(${hash % 360} 85% 68%)`);
  return el;
}
