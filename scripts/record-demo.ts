/**
 * Records a silent demo video (under 3 minutes) against a real Turnkey org with a virtual passkey.
 * Short on-screen callouts with time to read, a visible cursor, and highlight rings. No audio, no music.
 * Usage: TURNKEY_CREDENTIALS_DIR=... TURNKEY_API_BASE_URL=... npx tsx scripts/record-demo.ts
 * Output: demo/out/frankenvault-demo.mp4 and docs/screenshots/*.png
 */
import { chromium, type Page } from "playwright";
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { attachAuthenticator } from "./e2e";

const PORT = 8801;
const out = "demo/out";
const shots = "docs/screenshots";
mkdirSync(out, { recursive: true });
mkdirSync(shots, { recursive: true });
const work = mkdtempSync(join(process.env.KIROCREW_SCRATCH ?? tmpdir(), "fv-demo-"));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const TOTAL = 12;

/** Runs inside every page: callout card, highlight ring, cursor, full-screen slides. */
const OVERLAY = () => {
  const css = `
  html{scroll-padding-bottom:140px} body{padding-bottom:124px}
  #feed{bottom:132px !important}
  #fv-callout{pointer-events:none;position:fixed;left:0;right:0;bottom:0;height:116px;z-index:99999;display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center;
    background:#07050dfa;border-top:2px solid #a6ff4d;padding:10px 40px;color:#f1eefb;font:16px/1.4 Inter,system-ui,sans-serif;box-shadow:0 -10px 40px #000a}
  #fv-callout .step{display:inline-block;font:800 11px/1 system-ui;letter-spacing:.14em;color:#0a0812;background:#a6ff4d;border-radius:99px;padding:4px 10px;margin-bottom:6px}
  #fv-callout .t{font:800 26px/1.15 Inter,system-ui,sans-serif;letter-spacing:-.01em}
  #fv-callout .s{color:#b9b2d6;margin-top:4px;font-size:17px}
  #fv-ring{position:fixed;z-index:99997;border:3px solid #a6ff4d;border-radius:12px;box-shadow:0 0 0 6px #a6ff4d25,0 0 30px #a6ff4d66;pointer-events:none;transition:all .25s}
  #fv-cursor{position:fixed;z-index:100000;width:22px;height:22px;margin:-4px 0 0 -4px;pointer-events:none;transition:left .22s,top .22s,opacity .2s;left:-50px;top:-50px;opacity:0}
  #fv-cursor svg{filter:drop-shadow(0 2px 3px #000a)}
  .fv-ripple{position:fixed;z-index:99998;width:14px;height:14px;margin:-7px;border-radius:50%;border:3px solid #a6ff4d;pointer-events:none;animation:fvr .55s ease-out forwards}
  @keyframes fvr{to{transform:scale(4);opacity:0}}
  #fv-slide{position:fixed;inset:0;z-index:99996;background:radial-gradient(800px 500px at 80% 0,#2b1a55,transparent 60%),#0a0812;color:#f1eefb;display:grid;place-items:center;text-align:center;font-family:Inter,system-ui,sans-serif;padding:40px}
  #fv-slide h1{font-size:68px;margin:10px 0;letter-spacing:-.02em} #fv-slide h1 em{font-style:normal;background:linear-gradient(90deg,#a6ff4d,#ff8a2a);-webkit-background-clip:text;color:transparent}
  #fv-slide p{font-size:24px;color:#b9b2d6;margin:6px 0} #fv-slide .k{color:#a6ff4d;font-weight:800;letter-spacing:.14em;text-transform:uppercase;font-size:14px}
  #fv-slide table{border-collapse:collapse;font:15px ui-monospace,Menlo,monospace;text-align:left;margin:22px auto 0;max-width:1100px}
  #fv-slide td,#fv-slide th{border:1px solid #3b3060;padding:8px 12px;max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap} #fv-slide th{color:#a6ff4d;text-transform:uppercase;font-size:12px;letter-spacing:.1em}
  #fv-slide pre{font:24px/1.7 ui-monospace,Menlo,monospace;color:#a6ff4d;text-align:left;margin:20px auto;display:inline-block}
  `;
  const install = () => {
    if (document.getElementById("fv-style")) return;
    const st = document.createElement("style");
    st.id = "fv-style";
    st.textContent = css;
    document.head.append(st);
    const cur = document.createElement("div");
    cur.id = "fv-cursor";
    cur.innerHTML = '<svg width="22" height="22" viewBox="0 0 24 24"><path d="M3 2l17 8-7 2-3 7z" fill="#fff" stroke="#000" stroke-width="1.5" stroke-linejoin="round"/></svg>';
    document.body.append(cur);
    window.addEventListener("mousemove", (e) => { cur.style.opacity = "1"; cur.style.left = e.clientX + "px"; cur.style.top = e.clientY + "px"; }, true);
    window.addEventListener("mousedown", (e) => {
      const r = document.createElement("div");
      r.className = "fv-ripple";
      r.style.left = e.clientX + "px";
      r.style.top = e.clientY + "px";
      document.body.append(r);
      setTimeout(() => r.remove(), 700);
    }, true);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", install);
  else install();
  (window as unknown as Record<string, unknown>).__fv = {
    callout(step: number, total: number, title: string, sub: string) {
      install();
      let el = document.getElementById("fv-callout");
      if (!el) { el = document.createElement("div"); el.id = "fv-callout"; document.body.append(el); }
      el.innerHTML = "";
      const mk = (cls: string, txt: string) => { const d = document.createElement("div"); d.className = cls; d.textContent = txt; el!.append(d); };
      mk("step", step > 0 ? `STEP ${step} OF ${total}` : "FRANKENVAULT");
      mk("t", title);
      if (sub) mk("s", sub);
    },
    hideCallout() { document.getElementById("fv-callout")?.remove(); },
    ring(selector: string | null, pad = 6) {
      document.getElementById("fv-ring")?.remove();
      if (!selector) return;
      const t = document.querySelector(selector);
      if (!t) return;
      const r = t.getBoundingClientRect();
      const d = document.createElement("div");
      d.id = "fv-ring";
      d.style.cssText = `left:${r.left - pad}px;top:${r.top - pad}px;width:${r.width + pad * 2}px;height:${r.height + pad * 2}px`;
      document.body.append(d);
    },
    slide(html: string | null) {
      document.getElementById("fv-slide")?.remove();
      if (!html) return;
      const s = document.createElement("div");
      s.id = "fv-slide";
      s.innerHTML = html;
      document.body.append(s);
    },
  };
};

type Fv = { callout(s: number, t: number, a: string, b: string): void; hideCallout(): void; ring(sel: string | null, pad?: number): void; slide(html: string | null): void };
const call = <K extends keyof Fv>(page: Page, fn: K, ...args: Parameters<Fv[K]>) =>
  page.evaluate(([f, a]) => ((window as unknown as { __fv: Record<string, (...x: unknown[]) => void> }).__fv[f as string] as (...x: unknown[]) => void)(...(a as unknown[])), [fn, args] as const);

async function main() {
  const dbPath = join(work, "demo.db");
  const server = spawn("npx", ["tsx", "src/server/index.ts"], {
    env: { ...process.env, PORT: String(PORT), FV_DB: dbPath, HOST: "127.0.0.1" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((res, rej) => {
    server.stdout.on("data", (d: Buffer) => d.toString().includes("listening") && res());
    server.on("exit", (c) => rej(new Error("server exited " + c)));
  });

  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 844 }, baseURL: `http://localhost:${PORT}`, acceptDownloads: true,
    recordVideo: { dir: work, size: { width: 1280, height: 844 } },
  });
  await ctx.addInitScript({ content: `window.__name = (f) => f; (${OVERLAY.toString()})();` });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
  await attachAuthenticator(page);

  /** Smooth cursor move, then click. */
  async function clickEl(selector: string) {
    const loc = page.locator(selector).first();
    await loc.waitFor({ state: "visible", timeout: 90_000 });
    await loc.scrollIntoViewIfNeeded();
    const b = (await loc.boundingBox())!;
    await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps: 18 });
    await sleep(350);
    await loc.click();
  }
  async function typeInto(selector: string, text: string) {
    const loc = page.locator(selector).first();
    await loc.scrollIntoViewIfNeeded();
    const b = (await loc.boundingBox())!;
    await page.mouse.move(b.x + 40, b.y + b.height / 2, { steps: 14 });
    await loc.click();
    await page.keyboard.type(text, { delay: 55 });
  }

  /** One scene: show the callout, run actions, and hold so the viewer can read it. */
  async function scene(step: number, title: string, sub: string, holdMs: number, actions: () => Promise<void>, ring: string | null = null) {
    const start = Date.now();
    await call(page, "callout", step, TOTAL, title, sub);
    await call(page, "ring", ring);
    await actions();
    const rest = holdMs - (Date.now() - start);
    if (rest > 0) await sleep(rest);
  }
  const slide = async (html: string, ms: number) => {
    await call(page, "hideCallout");
    await call(page, "ring", null);
    await call(page, "slide", html);
    await sleep(ms);
    await call(page, "slide", null);
  };

  await page.goto("/");
  await sleep(500);
  await slide(`<div><div class="k">Kiroween 2026 · Frankenstein</div><h1>Franken<em>vault</em></h1><p>A password vault and a private certificate authority</p><p>stitched onto Turnkey secure enclaves.</p></div>`, 5000);

  await scene(1, "No master password", "Your vault key is rebuilt from an enclave signature on every unlock.", 6500, async () => {
    await page.screenshot({ path: join(shots, "01-landing.png") });
  }, ".hero h1");

  await scene(2, "Create a passkey", "Turnkey makes a sub-organization that only your passkey controls.", 8000, async () => {
    await typeInto("#uname", "frank@lab.example");
    await sleep(600);
    await clickEl("[data-testid=create]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 90_000 });
  }, "[data-testid=create]");

  await scene(3, "Add a password", "Generated in your browser. Strength is estimated live.", 8000, async () => {
    await clickEl("[data-testid=new-login]");
    await typeInto("#f-title", "Example Bank");
    await typeInto("#f-url", "https://bank.example.com");
    await typeInto("#f-user", "frank@lab.example");
    await clickEl("[data-testid=generate]");
    await sleep(500);
    await page.screenshot({ path: join(shots, "02-login-editor.png") });
  }, "[data-testid=generate]");

  await scene(4, "One-time codes built in", "Paste a 2FA secret and the live code appears.", 6500, async () => {
    await typeInto("#f-totp", "JBSWY3DPEHPK3PXP");
    await sleep(800);
    await page.screenshot({ path: join(shots, "03-totp.png") });
  }, ".totpbox");

  await scene(5, "Sealed before it leaves", "AES-256-GCM in the browser. The server never sees the plaintext.", 7000, async () => {
    await clickEl("[data-testid=save-item]");
    await page.waitForSelector("[data-testid=item-list] >> text=Example Bank");
    await page.screenshot({ path: join(shots, "04-vault.png") });
  }, ".ev");

  // What the server actually stores.
  const db = new DatabaseSync(dbPath, { readOnly: true });
  const rows = db.prepare("SELECT id, version, nonce, ct FROM items LIMIT 1").all() as { id: string; version: number; nonce: string; ct: string }[];
  db.close();
  const r = rows[0]!;
  const esc = (x: string) => x.replace(/</g, "&lt;");
  await call(page, "callout", 6, TOTAL, "What our server stores", "Ciphertext only. No title, no username, no password, no key.");
  await call(page, "slide", `<div><div class="k">Server database · items table</div><h1 style="font-size:46px">Just <em>ciphertext</em></h1><table><tr><th>id</th><th>version</th><th>nonce</th><th>ciphertext</th></tr><tr><td>${esc(r.id)}</td><td>${r.version}</td><td>${esc(r.nonce)}</td><td>${esc(r.ct.slice(0, 90))}…</td></tr></table><p style="margin-top:26px">Titles, URLs, usernames and notes are inside the ciphertext.</p></div>`);
  await call(page, "callout", 6, TOTAL, "What our server stores", "Ciphertext only. No title, no username, no password, no key.");
  await page.screenshot({ path: join(shots, "05-server-ciphertext.png") });
  await sleep(7500);
  await call(page, "slide", null);

  await scene(7, "Lock wipes every key", "Unlocking asks the enclave to sign again. One signature.", 9500, async () => {
    await clickEl("[data-testid=lock]");
    await sleep(1500);
    await clickEl("[data-testid=unlock]");
    await page.waitForSelector("[data-testid=item-list] >> text=Example Bank", { timeout: 90_000 });
    await call(page, "ring", "[data-testid=sigs]");
  }, null);

  await scene(8, "A private CA, root key in the enclave", "Two passkey approvals: create the key, sign the root.", 10000, async () => {
    await clickEl("[data-testid=tab-certs]");
    await sleep(900);
    await clickEl("[data-testid=create-ca]");
    await page.waitForSelector("[data-testid=dl-root]", { timeout: 120_000 });
    await call(page, "ring", "[data-testid=chain]", 8);
    await page.screenshot({ path: join(shots, "06-ca.png") });
  }, null);

  await scene(9, "Issue a certificate", "The browser builds it. The enclave signs it. Costs 1 signature.", 11000, async () => {
    await typeInto("[data-testid=c-cn]", "svc.internal.test");
    await typeInto("#c-sans", "svc.internal.test, 10.1.2.3");
    await page.selectOption("[data-testid=c-via]", "root");
    await sleep(500);
    await clickEl("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=svc.internal.test", { timeout: 120_000 });
  }, "[data-testid=c-via]");

  await scene(10, "One signature, then free issuing", "A software intermediate signs the next certificates. 0 signatures.", 12000, async () => {
    await clickEl("[data-testid=make-inter]");
    await page.waitForSelector("text=software intermediate ready", { timeout: 120_000 });
    await call(page, "ring", ".node.mid", 6);
    await sleep(1500);
    await call(page, "ring", null);
    await typeInto("[data-testid=c-cn]", "api.internal.test");
    await clickEl("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=api.internal.test", { timeout: 90_000 });
    await call(page, "ring", "[data-testid=cert-list]", 6);
    await page.screenshot({ path: join(shots, "07-certificates.png"), fullPage: true });
  }, null);

  // Independent proof.
  const [dlRoot] = await Promise.all([page.waitForEvent("download"), clickEl("[data-testid=dl-root]")]);
  const rootPath = join(work, "root.pem");
  await dlRoot.saveAs(rootPath);
  const rows2 = page.locator("[data-testid=cert-list] .certrow");
  const lines: string[] = [];
  for (let i = 0; i < (await rows2.count()); i++) {
    const row = rows2.nth(i);
    const name = (await row.locator(".title").textContent())!;
    const [dl] = await Promise.all([page.waitForEvent("download"), row.getByText("Full chain").click()]);
    const chain = join(work, `${i}.chain.pem`);
    await dl.saveAs(chain);
    const certs = readFileSync(chain, "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!.map((c) => c + "\n");
    writeFileSync(join(work, `${i}.leaf.pem`), certs[0]!);
    writeFileSync(join(work, `${i}.mid.pem`), certs.slice(1).join(""));
    const res = execFileSync("openssl", ["verify", "-CAfile", rootPath, "-untrusted", join(work, `${i}.mid.pem`), join(work, `${i}.leaf.pem`)], { encoding: "utf8" });
    lines.push(`$ openssl verify -CAfile root.pem ${name}.pem`, `${name}.pem: ${res.includes("OK") ? "OK" : "FAILED"}`, "");
  }
  await call(page, "callout", 11, TOTAL, "Independent check", "OpenSSL verifies both chains against the root.");
  await call(page, "slide", `<div><div class="k">Third-party verification</div><pre>${esc(lines.join("\n"))}</pre></div>`);
  await call(page, "callout", 11, TOTAL, "Independent check", "OpenSSL verifies both chains against the root.");
  await page.screenshot({ path: join(shots, "08-openssl.png") });
  await sleep(7000);
  await call(page, "slide", null);

  await scene(12, "Every signature is counted", "Unlock 1. Root-signed cert 1. Intermediate cert 0. 25 free each month.", 9000, async () => {
    await clickEl("[data-testid=tab-settings]");
    await sleep(600);
    await page.screenshot({ path: join(shots, "09-settings-cost.png") });
    await call(page, "ring", ".grid .card:nth-child(2)", 6);
  }, null);

  await slide(`<div><h1>Franken<em>vault</em></h1><p>Zero-knowledge passwords · Enclave-backed CA · Honest costs</p><p style="margin-top:28px;color:#a6ff4d">github.com/arawal/frankenvault</p><p style="font-size:18px">Built with Kiro Crew · #KiroweenHackathon26</p></div>`, 6500);

  const total = (await page.evaluate(() => performance.now())) / 1000;
  const pageVideo = page.video()!;
  await ctx.close();
  const webm = await pageVideo.path();
  await browser.close();
  server.kill();

  const mp4 = join(out, "frankenvault-demo.mp4");
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", webm, "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "medium", "-crf", "21", "-movflags", "+faststart", mp4]);
  const dur = execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", mp4], { encoding: "utf8" }).trim();
  console.log(`recorded ${dur}s (page ${total.toFixed(0)}s) -> ${mp4}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
