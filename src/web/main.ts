import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { publicApi, type ServerConfig } from "./api";
import { DevEnclave, TurnkeyEnclave, type Enclave } from "./enclave";
import { Session, type Entry } from "./session";
import { clear, copySecret, download, h, toast } from "./dom";
import { DEFAULT_GEN, estimateBits, generatePassword, pwnedCount } from "../shared/password";
import { totp } from "../shared/totp";
import * as trusted from "./trusted";
import { daysLeft, summarize } from "../shared/pki";
import type { CertItem, LoginItem, NoteItem } from "./model";

const IDLE_MS = 5 * 60_000;
const FREE_SIGS = 25;
const SIG_PRICE = 0.1;

const root = document.getElementById("app")!;
let cfg: ServerConfig;
let enclave: Enclave;
let session: Session | null = null;
let tab: "vault" | "certs" | "settings" = "vault";
let query = "";
let sigCount = 0;
let idleTimer: number | undefined;

/** Counts enclave signatures so users can see exactly what they are spending. */
function metered(e: Enclave): Enclave {
  const w = Object.create(e) as Enclave;
  const bump = <A extends unknown[], R>(f: (...a: A) => Promise<R>) => (...a: A) => {
    sigCount++;
    return f.apply(e, a);
  };
  w.signMaster = bump(e.signMaster);
  w.signCa = bump(e.signCa);
  return w;
}

async function boot() {
  cfg = await publicApi.config();
  enclave = metered(cfg.mode === "dev" ? new DevEnclave() : new TurnkeyEnclave(cfg.turnkeyBaseUrl));
  renderAuth();
}

function lock(forget = false) {
  if (forget) void session?.forgetDevice();
  session = null;
  window.clearTimeout(idleTimer);
  renderAuth();
}

function bumpIdle() {
  window.clearTimeout(idleTimer);
  if (session) idleTimer = window.setTimeout(() => { toast("Locked after 5 minutes idle"); lock(false); }, IDLE_MS);
}
for (const ev of ["pointerdown", "keydown"]) window.addEventListener(ev, bumpIdle, { passive: true });

async function run(btn: HTMLButtonElement | null, fn: () => Promise<void>) {
  if (btn) btn.disabled = true;
  try {
    await fn();
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    toast(/NotAllowed|cancel/i.test(msg) ? "Passkey prompt was cancelled." : msg, "err");
    console.error(e);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/* ================================ auth ================================ */

function renderAuth() {
  clear(root);
  const known = Session.rememberedAccount();
  const name = h("input", { id: "uname", autocomplete: "username", placeholder: "Your name or alias", maxlength: 64 });
  const create = h("button", { class: "btn primary", "data-testid": "create", onclick: () => run(create, async () => {
    const userName = name.value.trim();
    if (!userName) throw new Error("Pick a name first");
    session = await Session.signUp(enclave, userName);
    tab = "vault";
    renderApp();
  }) }, "Create vault with a passkey");
  const unlock = h("button", { class: "btn primary", "data-testid": "unlock", onclick: () => run(unlock, async () => {
    session = await Session.signIn(enclave);
    tab = "vault";
    renderApp();
  }) }, known ? "Unlock with passkey" : "Sign in with a passkey");

  const trust = h("input", { type: "checkbox", id: "trust", checked: trusted.enabled(), onchange: (e: Event) => trusted.setEnabled((e.target as HTMLInputElement).checked) });
  root.append(
    cfg.mode === "dev" ? h("div", { class: "banner" }, "DEV MODE: keys are stored in this browser, not in a Turnkey enclave. Not secure. For trying the interface only.") : null as never,
    h("main", {},
      h("section", { class: "hero" },
        h("img", { class: "bolt", src: "/bolt.svg", alt: "" }),
        h("h1", {}, "Frankenvault"),
        h("p", { class: "muted" }, "Passwords and a private certificate authority, stitched onto Turnkey secure enclaves. Your master key is never stored anywhere."),
      ),
      h("div", { class: "grid" },
        h("div", { class: "card stitch" }, h("h2", {}, known ? "Welcome back" : "Raise a vault"), known ? h("p", { class: "muted" }, "This device remembers your vault. One passkey touch unlocks it.") : h("div", {}, h("label", { for: "uname" }, "Name"), name), h("div", { class: "row", style: "margin-top:.75rem" }, known ? unlock : create, known ? null : unlock, known ? h("button", { class: "btn small", onclick: () => { Session.forget(); renderAuth(); } }, "Not me") : null),
          h("div", { class: "row", style: "margin-top:.75rem" }, trust, h("label", { for: "trust", style: "margin:0" }, "Keep this device unlocked for 12 hours. Saves Turnkey signatures. Anyone using this browser profile can open the vault. Off by default."))),
        h("div", { class: "card" }, h("h2", {}, "How it stays safe"), h("ol", { class: "steps" },
          h("li", {}, "Your passkey is the only key to your Turnkey sub-organization. Our server has no access to it."),
          h("li", {}, "Unlocking asks the enclave to sign a fixed message. Only you can ask."),
          h("li", {}, "That signature becomes your encryption key in this tab. It is never saved."),
          h("li", {}, "The server stores ciphertext only."),
        )),
      ),
    ),
  );
}

/* ================================ shell ================================ */

function renderApp() {
  if (!session) return renderAuth();
  bumpIdle();
  clear(root);
  const navBtn = (id: typeof tab, label: string) => h("button", { "aria-current": tab === id ? "page" : undefined, "data-testid": "tab-" + id, onclick: () => { tab = id; renderApp(); } }, label);
  const paid = Math.max(0, sigCount - FREE_SIGS);
  root.append(
    cfg.mode === "dev" ? h("div", { class: "banner" }, "DEV MODE: not secure. Software keys in this browser.") : null as never,
    h("header", { class: "top" },
      h("div", { class: "brand" }, h("img", { src: "/bolt.svg", alt: "" }), "Frankenvault"),
      h("nav", { "aria-label": "Sections" }, navBtn("vault", "Passwords"), navBtn("certs", "Certificates"), navBtn("settings", "Settings")),
      h("span", { class: "spacer" }),
      h("span", { class: "pill", title: `Enclave signatures this session. First ${FREE_SIGS}/month are free on Turnkey, then $${SIG_PRICE} each.`, "data-testid": "sigs" }, `${sigCount} enclave signature${sigCount === 1 ? "" : "s"}${paid ? ` (~$${(paid * SIG_PRICE).toFixed(2)})` : ""}`),
      h("button", { class: "btn small", "data-testid": "lock", onclick: () => lock(true) }, "Lock"),
    ),
  );
  const main = h("main", {});
  root.append(main);
  if (tab === "vault") renderVault(main);
  else if (tab === "certs") renderCerts(main);
  else renderSettings(main);
}

/* ================================ passwords ================================ */

function renderVault(main: HTMLElement) {
  const s = session!;
  const search = h("input", { type: "search", placeholder: "Search passwords and notes", "aria-label": "Search", value: query, "data-testid": "search", oninput: (e: Event) => { query = (e.target as HTMLInputElement).value; paint(); } });
  const list = h("ul", { class: "list", "data-testid": "item-list" });
  const paint = () => {
    clear(list);
    const q = query.toLowerCase();
    const items = [...s.list("login"), ...s.list("note")].filter((e) => !q || `${e.data.title} ${"username" in e.data ? e.data.username : ""} ${"url" in e.data ? e.data.url : ""}`.toLowerCase().includes(q));
    if (items.length === 0) list.append(h("li", { class: "muted" }, q ? "Nothing matches." : "The crypt is empty. Add your first password."));
    for (const e of items) {
      list.append(h("li", { tabindex: 0, role: "button", onclick: () => openEditor(e), onkeydown: (ev: Event) => { if ((ev as KeyboardEvent).key === "Enter") openEditor(e); } },
        h("span", { class: "title" }, e.data.title || "(untitled)"),
        h("span", { class: "muted" }, "username" in e.data ? e.data.username : "secure note"),
        h("span", { class: "spacer" }),
        e.data.kind === "login" ? h("button", { class: "btn small", "aria-label": `Copy password for ${e.data.title}`, onclick: (ev: Event) => { ev.stopPropagation(); void copySecret((e.data as LoginItem).password, "Password"); } }, "Copy") : null,
      ));
    }
  };
  main.append(
    h("div", { class: "row", style: "margin-bottom:1rem" }, h("div", { style: "flex:1;min-width:200px" }, search),
      h("button", { class: "btn primary", "data-testid": "new-login", onclick: () => openEditor() }, "+ Password"),
      h("button", { class: "btn", onclick: () => openEditor(undefined, "note") }, "+ Note")),
    h("div", { class: "card" }, list),
  );
  paint();
}

function openEditor(entry?: Entry, kind: "login" | "note" = "login") {
  const s = session!;
  const cur = entry?.data;
  const isNote = (cur?.kind ?? kind) === "note";
  const login = cur?.kind === "login" ? cur : undefined;
  const f = {
    title: h("input", { id: "f-title", value: cur?.title ?? "", maxlength: 120 }),
    url: h("input", { id: "f-url", value: login?.url ?? "", placeholder: "https://", maxlength: 500 }),
    user: h("input", { id: "f-user", value: login?.username ?? "", autocomplete: "off", maxlength: 200 }),
    pass: h("input", { id: "f-pass", type: "password", value: login?.password ?? "", autocomplete: "new-password", maxlength: 500 }),
    totp: h("input", { id: "f-totp", value: login?.totp ?? "", placeholder: "Base32 secret (optional)", autocomplete: "off", maxlength: 200 }),
    notes: h("textarea", { id: "f-notes", maxlength: 5000 }, cur && "notes" in cur ? cur.notes : ""),
  };
  const meter = h("div", { class: "muted", "aria-live": "polite" });
  const bar = h("div", { class: "bar" }, h("i", { style: "width:0" }));
  const code = h("div", { class: "totp", "aria-live": "off" });
  const updateMeter = () => {
    const bits = estimateBits(f.pass.value);
    meter.textContent = f.pass.value ? `~${bits} bits of entropy` : "";
    (bar.firstChild as HTMLElement).setAttribute("style", `width:${Math.min(100, bits)}%`);
  };
  f.pass.addEventListener("input", updateMeter);
  updateMeter();
  let tick: number | undefined;
  const paintTotp = async () => {
    try { code.textContent = f.totp.value.trim() ? `${await totp(f.totp.value)}  (${30 - (Math.floor(Date.now() / 1000) % 30)}s)` : ""; } catch { code.textContent = "invalid secret"; }
  };
  tick = window.setInterval(paintTotp, 1000);
  void paintTotp();

  const dlg = h("dialog", { "aria-labelledby": "dlg-title" });
  const close = () => { window.clearInterval(tick); dlg.close(); dlg.remove(); };
  dlg.addEventListener("cancel", () => window.clearInterval(tick));
  const gen = () => { f.pass.value = generatePassword(DEFAULT_GEN); f.pass.type = "text"; updateMeter(); };
  const save = h("button", { class: "btn primary", "data-testid": "save-item", onclick: () => run(save, async () => {
    if (!f.title.value.trim()) throw new Error("Title is required");
    const now = Date.now();
    const base = { title: f.title.value.trim(), createdAt: cur?.createdAt ?? now, updatedAt: now };
    const data: LoginItem | NoteItem = isNote
      ? { kind: "note", notes: f.notes.value, ...base }
      : { kind: "login", url: f.url.value.trim(), username: f.user.value, password: f.pass.value, totp: f.totp.value.trim(), notes: f.notes.value, ...base };
    await s.save(data, entry?.id);
    toast("Sealed in the vault.");
    close();
    renderApp();
  }) }, "Save");
  const del = entry ? h("button", { class: "btn danger", onclick: () => run(del, async () => {
    if (!confirm("Delete this item permanently?")) return;
    await s.remove(entry.id);
    close();
    renderApp();
  }) }, "Delete") : null;
  const breach = h("button", { class: "btn small", onclick: () => run(breach, async () => {
    const n = await pwnedCount(f.pass.value);
    toast(n ? `Seen in ${n.toLocaleString()} known breaches. Change it.` : "Not found in known breaches.", n ? "err" : "ok");
  }) }, "Check breaches");

  const nodes: (Node | null)[] = [
    h("h2", { id: "dlg-title" }, entry ? "Edit" : isNote ? "New note" : "New password"),
    h("div", { class: "grid" },
      h("div", {}, h("label", { for: "f-title" }, "Title"), f.title),
      isNote ? null : h("div", {}, h("label", { for: "f-url" }, "Website"), f.url),
      isNote ? null : h("div", {}, h("label", { for: "f-user" }, "Username"), f.user),
      isNote ? null : h("div", {}, h("label", { for: "f-pass" }, "Password"), f.pass, bar, meter),
    ),
    isNote ? null : h("div", { class: "row", style: "margin:.5rem 0" },
      h("button", { class: "btn small", "data-testid": "generate", onclick: gen }, "Generate"),
      h("button", { class: "btn small", onclick: () => { f.pass.type = f.pass.type === "password" ? "text" : "password"; } }, "Show / hide"),
      h("button", { class: "btn small", onclick: () => void copySecret(f.pass.value, "Password") }, "Copy"),
      breach),
    isNote ? null : h("div", {}, h("label", { for: "f-totp" }, "One-time code secret"), f.totp, code),
    h("div", {}, h("label", { for: "f-notes" }, "Notes"), f.notes),
    h("div", { class: "row", style: "margin-top:1rem" }, save, h("button", { class: "btn", onclick: close }, "Cancel"), h("span", { class: "spacer" }), del),
  ];
  dlg.append(...nodes.filter((n): n is Node => n !== null));
  document.body.append(dlg);
  dlg.showModal();
}

/* ================================ certificates ================================ */

function renderCerts(main: HTMLElement) {
  const s = session!;
  const ca = s.ca;
  if (!ca) {
    const cn = h("input", { id: "ca-cn", value: "Frankenvault Root CA", maxlength: 64 });
    const org = h("input", { id: "ca-org", value: "My Lab", maxlength: 64 });
    const yrs = h("input", { id: "ca-years", type: "number", min: 1, max: 20, value: 10 });
    const go = h("button", { class: "btn primary", "data-testid": "create-ca", onclick: () => run(go, async () => {
      await s.createCa(cn.value.trim(), org.value.trim(), Number(yrs.value));
      toast("Root CA raised. Its key never leaves the enclave.");
      renderApp();
    }) }, "Raise the root CA");
    main.append(h("div", { class: "card stitch" },
      h("h2", {}, "Raise a private certificate authority"),
      h("p", { class: "muted" }, "The root key is created inside a Turnkey enclave and can only sign when you approve with your passkey. Two approvals: create the key, then sign the root certificate."),
      h("div", { class: "grid" }, h("div", {}, h("label", { for: "ca-cn" }, "CA name"), cn), h("div", {}, h("label", { for: "ca-org" }, "Organization"), org), h("div", {}, h("label", { for: "ca-years" }, "Valid for (years)"), yrs)),
      h("div", { style: "margin-top:1rem" }, go)));
    return;
  }

  const rootCert = new x509.X509Certificate(ca.data.rootCertPem);
  const inter = s.intermediate;
  const left = daysLeft(rootCert.notAfter.toISOString());
  main.append(h("div", { class: "card stitch" },
    h("div", { class: "row" }, h("h2", { style: "margin:0" }, ca.data.title), h("span", { class: "pill good" }, "key in enclave"), h("span", { class: "pill" }, `expires in ${left} days`)),
    h("p", { class: "muted mono" }, "SHA-256 ..."),
    h("div", { class: "row" },
      h("button", { class: "btn", "data-testid": "dl-root", onclick: () => download("frankenvault-root-ca.pem", ca.data.rootCertPem) }, "Download root certificate"),
      inter ? h("span", { class: "pill good" }, "software intermediate ready (free issuance)") : h("button", { class: "btn", "data-testid": "make-inter", title: "One passkey approval. Afterwards, certificates are issued without touching Turnkey.", onclick: (e: Event) => run(e.target as HTMLButtonElement, async () => { await s.createIntermediate(); toast("Intermediate created."); renderApp(); }) }, "Create intermediate for free issuance"),
    ),
    h("p", { class: "muted" }, "Trust the root once on your machines or servers, then every certificate below validates."),
  ));
  void thumbprint(rootCert).then((t) => { const el = main.querySelector(".mono"); if (el) el.textContent = `SHA-256 ${t}`; });

  const cn = h("input", { id: "c-cn", placeholder: "app.internal.example", "data-testid": "c-cn", maxlength: 253 });
  const sans = h("input", { id: "c-sans", placeholder: "extra names, comma separated (DNS, IP, email)", maxlength: 1000 });
  const days = h("input", { id: "c-days", type: "number", min: 1, max: 825, value: 90 });
  const kind = h("select", { id: "c-kind" }, h("option", { value: "server" }, "Server (TLS)"), h("option", { value: "client" }, "Client (mTLS)"));
  const via = h("select", { id: "c-via", "data-testid": "c-via" }, h("option", { value: "root" }, "Root in enclave (passkey touch, 1 signature)"), inter ? h("option", { value: "intermediate" }, "Software intermediate (free)") : null);
  if (inter) via.value = "intermediate";
  const issue = h("button", { class: "btn primary", "data-testid": "issue", onclick: () => run(issue, async () => {
    if (!cn.value.trim()) throw new Error("Common name is required");
    await s.issue({ commonName: cn.value.trim(), sans: sans.value.split(",").map((x) => x.trim()).filter(Boolean), days: Number(days.value), kind: kind.value as "server" | "client", via: via.value as "root" | "intermediate" });
    toast("Certificate issued and sealed in the vault.");
    renderApp();
  }) }, "Issue certificate");
  main.append(h("div", { class: "card" }, h("h3", {}, "Issue a certificate"),
    h("div", { class: "grid" }, h("div", {}, h("label", { for: "c-cn" }, "Common name"), cn), h("div", {}, h("label", { for: "c-sans" }, "Subject alternative names"), sans), h("div", {}, h("label", { for: "c-days" }, "Valid for (days)"), days), h("div", {}, h("label", { for: "c-kind" }, "Type"), kind), h("div", {}, h("label", { for: "c-via" }, "Signed by"), via)),
    h("div", { style: "margin-top:1rem" }, issue)));

  const list = h("ul", { class: "list", "data-testid": "cert-list" });
  const certs = s.list("cert");
  if (certs.length === 0) list.append(h("li", { class: "muted" }, "No certificates yet."));
  for (const e of certs) list.append(certRow(e as Entry & { data: CertItem }));
  main.append(h("div", { class: "card" }, h("h3", {}, "Certificates"), list));
}

function certRow(e: Entry & { data: CertItem }): HTMLElement {
  const d = e.data;
  const left = daysLeft(d.notAfter);
  const cls = left < 0 ? "bad" : left < 30 ? "soon" : "ok";
  const info = summarize(new x509.X509Certificate(d.certPem));
  const li = h("li", { style: "flex-wrap:wrap", onclick: () => undefined },
    h("span", { class: "title" }, d.title), h("span", { class: "badge" }, d.certKind), h("span", { class: "badge" }, d.issuedBy === "root" ? "enclave-signed" : "intermediate"),
    h("span", { class: `badge ${cls}` }, left < 0 ? `expired ${-left}d ago` : `${left}d left`),
    h("span", { class: "muted mono" }, info.sans.join(", ")),
    h("span", { class: "spacer" }),
    h("button", { class: "btn small", onclick: () => download(`${d.title}.crt`, d.certPem) }, "Cert"),
    h("button", { class: "btn small", onclick: () => download(`${d.title}-chain.pem`, d.certPem + d.chainPem) }, "Full chain"),
    h("button", { class: "btn small", onclick: () => download(`${d.title}.key`, d.keyPkcs8) }, "Private key"),
    h("button", { class: "btn small danger", onclick: (ev: Event) => run(ev.target as HTMLButtonElement, async () => { if (confirm(`Delete ${d.title}?`)) { await session!.remove(e.id); renderApp(); } }) }, "Delete"),
  );
  return li;
}

async function thumbprint(c: x509.X509Certificate): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", c.rawData));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join(":");
}

/* ================================ settings ================================ */

function renderSettings(main: HTMLElement) {
  const s = session!;
  const add = h("button", { class: "btn", "data-testid": "add-passkey", onclick: () => run(add, async () => { await s.addPasskey("Backup passkey " + new Date().toISOString().slice(0, 10)); toast("Backup passkey added. It unlocks the same vault."); }) }, "Add a backup passkey");
  const exp = h("button", { class: "btn", onclick: () => {
    if (!confirm("This file contains your passwords in plain text. Store it somewhere safe and delete it after use. Continue?")) return;
    download("frankenvault-export.json", JSON.stringify([...s.entries.values()].map((e) => e.data), null, 2), "application/json");
  } }, "Export everything (plain JSON)");
  const burn = h("button", { class: "btn danger", onclick: () => run(burn, async () => {
    if (!confirm("Delete all encrypted data from the server? Your Turnkey keys remain until you delete the sub-organization in Turnkey.")) return;
    await s.destroyAccount();
    lock();
  }) }, "Delete my stored vault");
  main.append(
    h("div", { class: "card" }, h("h3", {}, "Recovery"), h("p", { class: "muted" }, "Your vault key comes from your passkey through the enclave. Lose every passkey and the vault cannot be opened, by design. Add a backup now."), add),
    h("div", { class: "card" }, h("h3", {}, "Spend this session"), h("p", {}, `${sigCount} enclave signature${sigCount === 1 ? "" : "s"}. Unlocking costs 1, each root-signed certificate costs 1, intermediate-signed certificates cost 0. Turnkey includes ${FREE_SIGS} free per month, then $${SIG_PRICE.toFixed(2)} each.`)),
    h("div", { class: "card" }, h("h3", {}, "Your data"), h("div", { class: "row" }, exp, burn)),
    h("div", { class: "card" }, h("h3", {}, "About this session"), h("p", { class: "muted" }, `Mode: ${cfg.mode === "dev" ? "DEV (software keys, not secure)" : "Turnkey enclave"}. Vault ID: `), h("p", { class: "mono" }, s.subOrgId)),
  );
}

boot().catch((e) => {
  root.textContent = "Could not start: " + (e instanceof Error ? e.message : String(e));
});
