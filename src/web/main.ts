import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { publicApi, type ServerConfig } from "./api";
import { DevEnclave, TurnkeyEnclave, type Enclave } from "./enclave";
import { Session, type Entry } from "./session";
import { avatar, clear, copySecret, download, feed, h, toast } from "./dom";
import { DEFAULT_GEN, estimateBits, generatePassword, pwnedCount } from "../shared/password";
import { totp } from "../shared/totp";
import { daysLeft } from "../shared/pki";
import * as trusted from "./trusted";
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
let selected: string | "new" | "new-note" | null = null;
let sigCount = 0;
let idleTimer: number | undefined;
let totpTimer: number | undefined;

/** Counts enclave signatures so users can see exactly what they spend, and narrates each one. */
function metered(e: Enclave): Enclave {
  const w = Object.create(e) as Enclave;
  const wrap = <A extends unknown[], R>(f: (...a: A) => Promise<R>, label: string) => async (...a: A): Promise<R> => {
    const waiting = feed(`Waiting for your passkey: ${label}`, "wait", 60_000);
    try {
      const r = await f.apply(e, a);
      sigCount++;
      feed(`Passkey approved. Enclave signed (${label}). Signatures used: ${sigCount}`, "enclave");
      return r;
    } finally {
      waiting.remove();
      refreshMeter();
    }
  };
  w.signMaster = wrap(e.signMaster, "unlock vault");
  w.signCa = wrap(e.signCa, "certificate authority");
  return w;
}

function refreshMeter() {
  const el = document.querySelector("[data-testid=sigs]");
  if (el) el.textContent = meterText();
}
function meterText(): string {
  const paid = Math.max(0, sigCount - FREE_SIGS);
  return `${sigCount} enclave signature${sigCount === 1 ? "" : "s"}${paid ? ` (~$${(paid * SIG_PRICE).toFixed(2)})` : ""}`;
}

async function boot() {
  cfg = await publicApi.config();
  enclave = metered(cfg.mode === "dev" ? new DevEnclave() : new TurnkeyEnclave(cfg.turnkeyBaseUrl));
  renderAuth();
}

function lock(forget = false) {
  if (forget) void session?.forgetDevice();
  session = null;
  selected = null;
  window.clearInterval(totpTimer);
  window.clearTimeout(idleTimer);
  feed("Locked. Keys wiped from memory.", "info");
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

const banner = () => (cfg.mode === "dev" ? h("div", { class: "banner" }, "DEV MODE: software keys in this browser, not a Turnkey enclave. Not secure. For trying the interface only.") : null);
const add = (parent: HTMLElement, ...kids: (Node | null)[]) => parent.append(...kids.filter((k): k is Node => k !== null));

/* ================================ auth ================================ */

function renderAuth() {
  clear(root);
  const known = Session.rememberedAccount();
  const name = h("input", { id: "uname", autocomplete: "username webauthn", placeholder: "Your name or email", maxlength: 64 });
  const create = h("button", { class: "btn primary big", "data-testid": "create", onclick: () => run(create, async () => {
    const userName = name.value.trim();
    if (!userName) throw new Error("Type a name first");
    session = await Session.signUp(enclave, userName);
    feed("Vault created. Your passkey is the only key to your Turnkey sub-organization.", "enclave");
    tab = "vault"; selected = null;
    renderApp();
  }) }, "Create vault with a passkey");
  const unlock = h("button", { class: known ? "btn primary big" : "btn ghost", "data-testid": "unlock", onclick: () => run(unlock, async () => {
    session = await Session.signIn(enclave);
    tab = "vault"; selected = null;
    renderApp();
  }) }, known ? "Unlock with passkey" : "I already have a vault");
  const trust = h("input", { type: "checkbox", id: "trust", checked: trusted.enabled(), onchange: (e: Event) => trusted.setEnabled((e.target as HTMLInputElement).checked) });

  const signin = h("div", { class: "card signin-card" },
    h("h2", {}, known ? "Welcome back" : "Raise a vault"),
    known
      ? h("p", { class: "muted" }, "This device remembers your vault. One passkey touch opens it.")
      : h("div", { class: "field" }, h("label", { for: "uname" }, "Name"), name),
    h("div", { class: "row" }, known ? unlock : create, known ? null : unlock,
      known ? h("button", { class: "btn small ghost", onclick: () => { Session.forget(); renderAuth(); } }, "Not me") : null),
    h("div", { class: "row", style: "margin-top:1rem;align-items:flex-start" }, trust,
      h("label", { for: "trust", style: "margin:0;text-transform:none;letter-spacing:0;font-weight:400;flex:1" }, "Keep this device unlocked for 12 hours. Saves Turnkey signatures. Anyone using this browser profile can open the vault. Off by default.")),
  );

  const main = h("main", {});
  add(main,
    h("section", { class: "hero" },
      h("div", {},
        h("img", { class: "bolt", src: "/bolt.svg", alt: "" }),
        h("div", { class: "eyebrow" }, "Passwords + private CA, on Turnkey enclaves"),
        h("h1", {}, "Your vault key is ", h("em", {}, "never stored"), "."),
        h("p", { class: "lead" }, "Your passkey asks a secure enclave to sign. That signature is your encryption key, rebuilt on every unlock. The server holds only ciphertext. The same enclave guards your certificate authority."),
      ),
      signin,
    ),
    h("section", { class: "flow", "aria-label": "How it works" },
      h("div", {}, h("b", {}, "1 Passkey"), "Touch to approve. No master password to phish."),
      h("div", {}, h("b", {}, "2 Enclave"), "Turnkey signs a fixed message inside secure hardware."),
      h("div", {}, h("b", {}, "3 Vault key"), "Derived in your browser. Gone when you lock."),
      h("div", {}, h("b", {}, "4 Ciphertext"), "The server stores only encrypted items."),
    ),
  );
  add(root, banner(), main);
}

/* ================================ shell ================================ */

function renderApp() {
  if (!session) return renderAuth();
  bumpIdle();
  window.clearInterval(totpTimer);
  clear(root);
  const navBtn = (id: typeof tab, label: string) =>
    h("button", { "aria-current": tab === id ? "page" : undefined, "data-testid": "tab-" + id, onclick: () => { tab = id; renderApp(); } }, label);
  add(root,
    banner(),
    h("header", { class: "top" },
      h("div", { class: "brand" }, h("img", { src: "/bolt.svg", alt: "" }), "Frankenvault"),
      h("nav", { "aria-label": "Sections" }, navBtn("vault", "Passwords"), navBtn("certs", "Certificates"), navBtn("settings", "Settings")),
      h("span", { class: "spacer" }),
      h("span", { class: "pill meter", title: `First ${FREE_SIGS} signatures a month are free on Turnkey, then $${SIG_PRICE} each.` }, h("i", {}), h("span", { "data-testid": "sigs" }, meterText())),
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
  const list = h("ul", { "data-testid": "item-list", role: "listbox", "aria-label": "Items" });
  const pane = h("div", { class: "card", "data-testid": "detail" });
  const search = h("input", { type: "search", placeholder: "Search", "aria-label": "Search", value: query, "data-testid": "search", oninput: (e: Event) => { query = (e.target as HTMLInputElement).value; paintList(); } });

  const paintList = () => {
    clear(list);
    const q = query.toLowerCase();
    const items = [...s.list("login"), ...s.list("note")].filter((e) => !q || `${e.data.title} ${"username" in e.data ? e.data.username : ""} ${"url" in e.data ? e.data.url : ""}`.toLowerCase().includes(q));
    if (items.length === 0) {
      list.append(h("li", { class: "empty", style: "display:block;cursor:default" }, q ? "Nothing matches." : "The crypt is empty."));
    }
    for (const e of items) {
      const sub = e.data.kind === "login" ? e.data.username || e.data.url : "Secure note";
      const li = h("li", { role: "option", tabindex: 0, "aria-selected": String(selected === e.id), onclick: () => { selected = e.id; paintList(); paintPane(); }, onkeydown: (ev: Event) => { if ((ev as KeyboardEvent).key === "Enter") { selected = e.id; paintList(); paintPane(); } } },
        avatar(e.data.title || "?"),
        h("div", { style: "min-width:0;flex:1" }, h("div", { class: "t" }, e.data.title || "(untitled)"), h("div", { class: "s" }, sub)),
        e.data.kind === "login" ? h("button", { class: "btn small ghost", "aria-label": `Copy password for ${e.data.title}`, onclick: (ev: Event) => { ev.stopPropagation(); void copySecret((e.data as LoginItem).password, "Password"); } }, "Copy") : null,
      );
      list.append(li);
    }
  };

  const paintPane = () => {
    window.clearInterval(totpTimer);
    clear(pane);
    if (!selected) {
      add(pane, h("div", { class: "empty" }, h("img", { class: "bolt", src: "/bolt.svg", alt: "" }), h("h3", {}, "Select an item"), h("p", {}, "Or add a new password. Everything is sealed in your browser before it leaves.")));
      return;
    }
    const entry = selected.startsWith("new") ? undefined : s.entries.get(selected);
    editor(pane, entry, selected === "new-note" ? "note" : "login", () => { selected = null; renderApp(); }, (id) => { selected = id; renderApp(); });
  };

  const left = h("div", { class: "card listpane" },
    h("div", { class: "row", style: "flex-wrap:nowrap" }, h("div", { style: "flex:1" }, search),
      h("button", { class: "btn primary", "data-testid": "new-login", title: "New password", onclick: () => { selected = "new"; paintList(); paintPane(); } }, "+ Add"),
      h("button", { class: "btn", title: "New note", "aria-label": "New note", onclick: () => { selected = "new-note"; paintList(); paintPane(); } }, "Note")),
    list);
  add(main, h("div", { class: "split" }, left, pane));
  paintList();
  paintPane();
}

function editor(pane: HTMLElement, entry: Entry | undefined, kind: "login" | "note", onClose: () => void, onSaved: (id: string) => void) {
  const s = session!;
  const cur = entry?.data;
  const isNote = (cur?.kind ?? kind) === "note";
  const login = cur?.kind === "login" ? cur : undefined;
  const f = {
    title: h("input", { id: "f-title", value: cur?.title ?? "", maxlength: 120, placeholder: isNote ? "Note title" : "Example Bank" }),
    url: h("input", { id: "f-url", value: login?.url ?? "", placeholder: "https://", maxlength: 500 }),
    user: h("input", { id: "f-user", value: login?.username ?? "", autocomplete: "off", maxlength: 200 }),
    pass: h("input", { id: "f-pass", type: "password", value: login?.password ?? "", autocomplete: "new-password", maxlength: 500 }),
    totp: h("input", { id: "f-totp", value: login?.totp ?? "", placeholder: "Base32 secret (optional)", autocomplete: "off", maxlength: 200 }),
    notes: h("textarea", { id: "f-notes", maxlength: 5000 }, cur && "notes" in cur ? cur.notes : ""),
  };
  const strengthBar = h("i", { style: "width:0" });
  const strengthTxt = h("div", { class: "muted", style: "font-size:.8rem;margin-top:.3rem", "aria-live": "polite" });
  const updateStrength = () => {
    const bits = estimateBits(f.pass.value);
    strengthTxt.textContent = f.pass.value ? `About ${bits} bits of entropy` : "";
    strengthBar.setAttribute("style", `width:${Math.min(100, Math.round((bits / 128) * 100))}%`);
  };
  f.pass.addEventListener("input", updateStrength);
  updateStrength();

  const code = h("div", { class: "totp" });
  const codeBar = h("i", { style: "width:100%" });
  const totpBox = h("div", { class: "totpbox", style: "display:none" }, code, h("div", { class: "totpbar" }, codeBar));
  const paintTotp = async () => {
    const secret = f.totp.value.trim();
    totpBox.style.display = secret ? "flex" : "none";
    if (!secret) return;
    try {
      const c = await totp(secret);
      code.textContent = `${c.slice(0, 3)} ${c.slice(3)}`;
      codeBar.setAttribute("style", `width:${((30 - (Math.floor(Date.now() / 1000) % 30)) / 30) * 100}%`);
    } catch {
      code.textContent = "invalid secret";
    }
  };
  f.totp.addEventListener("input", () => void paintTotp());
  totpTimer = window.setInterval(paintTotp, 1000);
  void paintTotp();

  const gen = () => { f.pass.value = generatePassword(DEFAULT_GEN); f.pass.type = "text"; updateStrength(); };
  const save = h("button", { class: "btn primary", "data-testid": "save-item", onclick: () => run(save, async () => {
    if (!f.title.value.trim()) throw new Error("Title is required");
    const now = Date.now();
    const base = { title: f.title.value.trim(), createdAt: cur?.createdAt ?? now, updatedAt: now };
    const data: LoginItem | NoteItem = isNote
      ? { kind: "note", notes: f.notes.value, ...base }
      : { kind: "login", url: f.url.value.trim(), username: f.user.value, password: f.pass.value, totp: f.totp.value.trim(), notes: f.notes.value, ...base };
    const saved = await s.save(data, entry?.id);
    feed("Sealed with AES-256-GCM in your browser. Server stores ciphertext only.", "seal");
    onSaved(saved.id);
  }) }, "Save");
  const del = entry ? h("button", { class: "btn danger", onclick: () => run(del, async () => {
    if (!confirm("Delete this item permanently?")) return;
    await s.remove(entry.id);
    onClose();
  }) }, "Delete") : null;
  const breach = h("button", { class: "btn small", onclick: () => run(breach, async () => {
    const n = await pwnedCount(f.pass.value);
    toast(n ? `Seen in ${n.toLocaleString()} known breaches. Change it.` : "Not found in known breaches.", n ? "err" : "ok");
  }) }, "Check breaches");

  add(pane,
    h("div", { class: "row", style: "margin-bottom:1rem" }, entry ? avatar(f.title.value) : null, h("h2", { style: "margin:0" }, entry ? "Edit" : isNote ? "New note" : "New password"), h("span", { class: "spacer" }), del),
    h("div", { class: "grid" },
      h("div", { class: "field" }, h("label", { for: "f-title" }, "Title"), f.title),
      isNote ? null : h("div", { class: "field" }, h("label", { for: "f-url" }, "Website"), f.url),
      isNote ? null : h("div", { class: "field" }, h("label", { for: "f-user" }, "Username"), f.user),
    ),
    isNote ? null : h("div", { class: "field" }, h("label", { for: "f-pass" }, "Password"),
      h("div", { class: "inputrow" }, f.pass,
        h("button", { class: "btn", "data-testid": "generate", onclick: gen }, "Generate"),
        h("button", { class: "btn", "aria-label": "Show or hide password", onclick: () => { f.pass.type = f.pass.type === "password" ? "text" : "password"; } }, "Show"),
        h("button", { class: "btn", onclick: () => void copySecret(f.pass.value, "Password") }, "Copy")),
      h("div", { class: "strength" }, strengthBar), strengthTxt, h("div", { style: "margin-top:.5rem" }, breach)),
    isNote ? null : h("div", { class: "field" }, h("label", { for: "f-totp" }, "One-time code secret"), f.totp, totpBox),
    h("div", { class: "field" }, h("label", { for: "f-notes" }, "Notes"), f.notes),
    h("div", { class: "row" }, save, h("button", { class: "btn ghost", onclick: onClose }, "Close")),
  );
}

/* ================================ certificates ================================ */

function renderCerts(main: HTMLElement) {
  const s = session!;
  const ca = s.ca;
  if (!ca) {
    const cn = h("input", { id: "ca-cn", value: "Frankenvault Root CA", maxlength: 64 });
    const org = h("input", { id: "ca-org", value: "My Lab", maxlength: 64 });
    const yrs = h("input", { id: "ca-years", type: "number", min: 1, max: 20, value: 10 });
    const go = h("button", { class: "btn primary big", "data-testid": "create-ca", onclick: () => run(go, async () => {
      await s.createCa(cn.value.trim(), org.value.trim(), Number(yrs.value));
      feed("Root CA raised. Its private key never leaves the enclave.", "enclave");
      renderApp();
    }) }, "Raise the root CA");
    add(main, h("div", { class: "card signin-card" },
      h("div", { class: "eyebrow" }, "Private certificate authority"),
      h("h2", {}, "Raise a root CA inside the enclave"),
      h("p", { class: "muted" }, "The root key is created in a Turnkey enclave and signs only when your passkey approves. Two approvals: create the key, then sign the root certificate."),
      h("div", { class: "grid" }, h("div", { class: "field" }, h("label", { for: "ca-cn" }, "CA name"), cn), h("div", { class: "field" }, h("label", { for: "ca-org" }, "Organization"), org), h("div", { class: "field" }, h("label", { for: "ca-years" }, "Valid for (years)"), yrs)),
      go));
    return;
  }

  const rootCert = new x509.X509Certificate(ca.data.rootCertPem);
  const inter = s.intermediate;
  const certs = s.list("cert") as (Entry & { data: CertItem })[];

  const mkInter = h("button", { class: "btn", "data-testid": "make-inter", title: "One passkey approval. Afterwards, certificates are issued without touching Turnkey.", onclick: () => run(mkInter, async () => { await s.createIntermediate(); feed("Intermediate signed by the enclave root. Issuing is now free.", "enclave"); renderApp(); }) }, "Create intermediate (free issuing)");
  const leaves = h("div", { class: "leaves" }, ...certs.slice(0, 4).map((c) => h("div", { class: "node leaf" }, h("div", { class: "k" }, c.data.certKind), h("div", { style: "font-weight:700" }, c.data.title))));
  if (certs.length > 4) leaves.append(h("div", { class: "muted" }, `+ ${certs.length - 4} more`));
  if (certs.length === 0) leaves.append(h("div", { class: "node leaf muted" }, h("div", { class: "k" }, "Certificates"), "None yet"));

  const chain = h("div", { class: "chain", "data-testid": "chain" },
    h("div", { class: "node root" },
      h("div", { class: "k" }, "Root CA · key in enclave"), h("h3", {}, ca.data.title),
      h("div", { class: "muted", style: "font-size:.85rem" }, `Expires in ${daysLeft(rootCert.notAfter.toISOString())} days`),
      h("div", { class: "row", style: "margin-top:.6rem" }, h("button", { class: "btn small", "data-testid": "dl-root", onclick: () => download("frankenvault-root-ca.pem", ca.data.rootCertPem) }, "Download root"))),
    h("div", { class: "link" }),
    inter
      ? h("div", { class: "node mid" }, h("div", { class: "k" }, "Intermediate · key in vault"), h("h3", {}, "Software intermediate"), h("div", { class: "muted", style: "font-size:.85rem" }, "software intermediate ready: free issuing"))
      : h("div", { class: "node mid" }, h("div", { class: "k" }, "Optional"), h("h3", {}, "Intermediate"), h("div", { class: "muted", style: "font-size:.85rem;margin-bottom:.5rem" }, "One signature now, free certificates after."), mkInter),
    h("div", { class: "link" }),
    leaves,
  );
  add(main, h("div", { class: "card" }, chain));

  const cn = h("input", { id: "c-cn", placeholder: "app.internal.example", "data-testid": "c-cn", maxlength: 253 });
  const sans = h("input", { id: "c-sans", placeholder: "extra names, comma separated (DNS, IP, email)", maxlength: 1000 });
  const days = h("input", { id: "c-days", type: "number", min: 1, max: 825, value: 90 });
  const kind = h("select", { id: "c-kind" }, h("option", { value: "server" }, "Server (TLS)"), h("option", { value: "client" }, "Client (mTLS)"));
  const via = h("select", { id: "c-via", "data-testid": "c-via" }, h("option", { value: "root" }, "Root in enclave · 1 signature"), inter ? h("option", { value: "intermediate" }, "Intermediate · free") : null);
  if (inter) via.value = "intermediate";
  const hint = h("span", { class: "costhint" });
  const setHint = () => { hint.textContent = via.value === "root" ? "Costs 1 enclave signature and a passkey touch." : "No enclave signature."; };
  via.addEventListener("change", setHint);
  setHint();
  const issue = h("button", { class: "btn primary", "data-testid": "issue", onclick: () => run(issue, async () => {
    if (!cn.value.trim()) throw new Error("Common name is required");
    await s.issue({ commonName: cn.value.trim(), sans: sans.value.split(",").map((x) => x.trim()).filter(Boolean), days: Number(days.value), kind: kind.value as "server" | "client", via: via.value as "root" | "intermediate" });
    feed("Certificate built in your browser, key sealed in the vault.", "seal");
    renderApp();
  }) }, "Issue certificate");
  add(main, h("div", { class: "card" }, h("h3", {}, "Issue a certificate"),
    h("div", { class: "grid" },
      h("div", { class: "field" }, h("label", { for: "c-cn" }, "Common name"), cn), h("div", { class: "field" }, h("label", { for: "c-sans" }, "Alternative names"), sans),
      h("div", { class: "field" }, h("label", { for: "c-days" }, "Valid for (days)"), days), h("div", { class: "field" }, h("label", { for: "c-kind" }, "Type"), kind),
      h("div", { class: "field" }, h("label", { for: "c-via" }, "Signed by"), via)),
    h("div", { class: "row" }, issue, hint)));

  const list = h("div", { "data-testid": "cert-list" });
  if (certs.length === 0) list.append(h("div", { class: "empty" }, "No certificates yet."));
  for (const e of certs) list.append(certRow(e));
  add(main, h("div", { class: "card" }, h("h3", {}, "Certificates"), list));
}

function certRow(e: Entry & { data: CertItem }): HTMLElement {
  const d = e.data;
  const left = daysLeft(d.notAfter);
  const total = Math.max(1, Math.round((new Date(d.notAfter).getTime() - d.createdAt) / 86_400_000));
  const pct = Math.max(0, Math.min(100, Math.round((left / total) * 100)));
  const cls = left < 0 ? "bad" : left < 30 ? "soon" : "";
  return h("div", { class: "certrow" },
    h("div", {},
      h("div", {}, h("span", { class: "title", style: "font-weight:700" }, d.title)),
      h("div", { class: "muted mono", style: "margin-top:.2rem" }, d.sans.join(", "))),
    h("div", {},
      h("div", {}, h("span", { class: "badge" }, d.certKind), h("span", { class: `badge ${d.issuedBy === "root" ? "enc" : "mid"}` }, d.issuedBy === "root" ? "enclave-signed" : "intermediate"), h("span", { class: "muted", style: "font-size:.85rem" }, left < 0 ? `expired ${-left}d ago` : `${left} days left`)),
      h("div", { class: `life ${cls}` }, h("i", { style: `width:${pct}%` }))),
    h("div", { class: "row" },
      h("button", { class: "btn small", onclick: () => download(`${d.title}.crt`, d.certPem) }, "Cert"),
      h("button", { class: "btn small", onclick: () => download(`${d.title}-chain.pem`, d.certPem + d.chainPem) }, "Full chain"),
      h("button", { class: "btn small", onclick: () => download(`${d.title}.key`, d.keyPkcs8) }, "Key"),
      h("button", { class: "btn small danger", onclick: (ev: Event) => run(ev.target as HTMLButtonElement, async () => { if (confirm(`Delete ${d.title}?`)) { await session!.remove(e.id); renderApp(); } }) }, "Delete")),
  );
}

/* ================================ settings ================================ */

function renderSettings(main: HTMLElement) {
  const s = session!;
  const addPk = h("button", { class: "btn", "data-testid": "add-passkey", onclick: () => run(addPk, async () => { await s.addPasskey("Backup passkey " + new Date().toISOString().slice(0, 10)); toast("Backup passkey added. It unlocks the same vault."); }) }, "Add a backup passkey");
  const exp = h("button", { class: "btn", onclick: () => {
    if (!confirm("This file contains your passwords in plain text. Store it somewhere safe and delete it after use. Continue?")) return;
    download("frankenvault-export.json", JSON.stringify([...s.entries.values()].map((e) => e.data), null, 2), "application/json");
  } }, "Export everything (plain JSON)");
  const burn = h("button", { class: "btn danger", onclick: () => run(burn, async () => {
    if (!confirm("Delete all encrypted data from the server? Your Turnkey keys remain until you delete the sub-organization in Turnkey.")) return;
    await s.destroyAccount();
    lock();
  }) }, "Delete my stored vault");
  add(main,
    h("div", { class: "grid" },
      h("div", { class: "card" }, h("h3", {}, "Recovery"), h("p", { class: "muted" }, "Your vault key comes from your passkey through the enclave. Lose every passkey and the vault cannot be opened, by design. Add a backup now."), addPk),
      h("div", { class: "card" }, h("h3", {}, "Spend this session"), h("p", { class: "totp", style: "font-size:1.6rem;letter-spacing:0" }, meterText()),
        h("p", { class: "muted" }, `Unlock: 1. Root-signed certificate: 1. Intermediate-signed certificate: 0. Turnkey includes ${FREE_SIGS} free a month, then $${SIG_PRICE.toFixed(2)} each.`))),
    h("div", { class: "card" }, h("h3", {}, "Your data"), h("div", { class: "row" }, exp, burn)),
    h("div", { class: "card" }, h("h3", {}, "This session"), h("p", { class: "muted" }, `Mode: ${cfg.mode === "dev" ? "DEV (software keys, not secure)" : "Turnkey enclave"}`), h("div", { class: "muted", style: "font-size:.8rem" }, "Vault ID"), h("div", { class: "mono" }, s.subOrgId)),
  );
}

boot().catch((e) => {
  root.textContent = "Could not start: " + (e instanceof Error ? e.message : String(e));
});
