/**
 * Records the demo video (under 3 minutes) against a real Turnkey org, with a virtual passkey,
 * on-screen captions, and a synthesized voice-over (macOS `say`). No copyrighted material.
 * Usage: TURNKEY_CREDENTIALS_DIR=... TURNKEY_API_BASE_URL=... npx tsx scripts/record-demo.ts
 * Output: demo/out/frankenvault-demo.mp4 and docs/screenshots/*.png
 */
import { chromium, type Page } from "playwright";
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { attachAuthenticator } from "./e2e";

const PORT = 8801;
const out = "demo/out";
const shots = "docs/screenshots";
mkdirSync(out, { recursive: true });
mkdirSync(shots, { recursive: true });
const work = mkdtempSync(join(process.env.KIROCREW_SCRATCH ?? tmpdir(), "fv-demo-"));

const VOICE = process.env.DEMO_VOICE ?? "Samantha";
const narration: Record<string, string> = {
  intro: "Frankenvault. A password vault and a private certificate authority, stitched onto Turnkey secure enclaves. There is no master password and no stored key.",
  signup: "Creating a vault means creating a passkey. Turnkey makes a sub organization that only this passkey controls. Our server cannot act inside it.",
  login: "Here is a login with a generated password, an entropy estimate, a breach check that sends only five hash characters, and live one time codes.",
  unlock: "Locking throws away every key in memory. Unlocking asks the enclave to sign a fixed message. The same signature comes back each time, and it becomes the vault key. One signature, no master password.",
  ca: "Now the certificate authority. The root key is born inside the enclave and cannot be exported by this app. Each root signature needs a passkey approval.",
  issue: "Issue a server certificate with alternative names. The browser builds it. The enclave signs it. The private key is sealed in the vault.",
  inter: "To keep costs down, one more signature mints a software intermediate. After that, issuing certificates is free.",
  verify: "Does it really work? OpenSSL, a third party, verifies both certificate chains against the root. Both say OK.",
  cost: "Every enclave signature is counted on screen. Unlock costs one, a root signed certificate costs one, intermediate certificates cost nothing. Turnkey includes twenty five free signatures a month.",
  outro: "Frankenvault. Zero knowledge passwords, an enclave backed certificate authority, and honest costs. Built with Kiro Crew for Kiroween.",
};

function makeAudio(): Record<string, { file: string; secs: number }> {
  const res: Record<string, { file: string; secs: number }> = {};
  for (const [k, text] of Object.entries(narration)) {
    const aiff = join(work, `${k}.aiff`);
    execFileSync("say", ["-v", VOICE, "-r", "175", "-o", aiff, text]);
    const wav = join(work, `${k}.wav`);
    execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", aiff, "-ar", "44100", "-ac", "1", wav]);
    const secs = Number(execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", wav], { encoding: "utf8" }).trim());
    res[k] = { file: wav, secs };
  }
  return res;
}

async function caption(page: Page, text: string) {
  await page.evaluate((t) => {
    let el = document.getElementById("demo-cap");
    if (!el) {
      el = document.createElement("div");
      el.id = "demo-cap";
      el.setAttribute("style", "position:fixed;left:50%;bottom:14px;transform:translateX(-50%);max-width:82%;background:#000c;color:#fff;font:600 20px system-ui;padding:10px 18px;border-radius:12px;z-index:99999;text-align:center;border:1px solid #9dff3a");
      document.body.append(el);
    }
    el.textContent = t;
  }, text);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const audio = makeAudio();
  const server = spawn("npx", ["tsx", "src/server/index.ts"], {
    env: { ...process.env, PORT: String(PORT), FV_DB: join(work, "demo.db"), HOST: "127.0.0.1" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((res, rej) => {
    server.stdout.on("data", (d: Buffer) => d.toString().includes("listening") && res());
    server.on("exit", (c) => rej(new Error("server exited " + c)));
  });

  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 720 }, baseURL: `http://localhost:${PORT}`, acceptDownloads: true,
    recordVideo: { dir: work, size: { width: 1280, height: 720 } },
  });
  const page = await ctx.newPage();
  page.on("console", (m) => console.log("[console]", m.type(), m.text().slice(0, 200)));
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
  await attachAuthenticator(page);
  const t0 = Date.now();
  const marks: { key: string; at: number }[] = [];

  /** Starts the scene's narration, runs the actions, and pads so the voice finishes before the next scene. */
  async function scene(key: keyof typeof narration, capText: string, actions: () => Promise<void>) {
    const start = Date.now();
    marks.push({ key, at: (start - t0) / 1000 });
    await caption(page, capText);
    await actions();
    const need = audio[key]!.secs * 1000 + 600 - (Date.now() - start);
    if (need > 0) await sleep(need);
  }

  await page.goto("/");
  await scene("intro", "Frankenvault: passwords + a private CA on Turnkey enclaves", async () => {
    await page.screenshot({ path: join(shots, "01-landing.png") });
  });

  await scene("signup", "Passkey creates a Turnkey sub-organization only you control", async () => {
    await page.click("#uname");
    await page.keyboard.type("frank@lab.example", { delay: 60 });
    await page.click("[data-testid=create]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 60_000 });
  });

  await scene("login", "Generator, entropy, breach check, live one-time codes", async () => {
    await page.click("[data-testid=new-login]");
    await page.fill("#f-title", "Example Bank");
    await page.fill("#f-url", "https://bank.example.com");
    await page.fill("#f-user", "frank@lab.example");
    await page.click("[data-testid=generate]");
    await page.fill("#f-totp", "JBSWY3DPEHPK3PXP");
    await sleep(1500);
    await page.screenshot({ path: join(shots, "02-login-editor.png") });
    await page.click("[data-testid=save-item]");
    await page.waitForSelector("text=Example Bank");
  });

  await scene("unlock", "Lock wipes keys. Unlock = 1 enclave signature. No master password.", async () => {
    await page.screenshot({ path: join(shots, "03-vault.png") });
    await page.click("[data-testid=lock]");
    await sleep(1200);
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("text=Example Bank", { timeout: 60_000 });
  });

  await scene("ca", "Root CA key is created inside the enclave", async () => {
    await page.click("[data-testid=tab-certs]");
    await sleep(800);
    await page.click("[data-testid=create-ca]");
    await page.waitForSelector("[data-testid=dl-root]", { timeout: 90_000 });
    await page.screenshot({ path: join(shots, "04-ca.png") });
  });

  await scene("issue", "Browser builds the certificate. The enclave signs it.", async () => {
    await page.fill("[data-testid=c-cn]", "svc.internal.test");
    await page.fill("#c-sans", "svc.internal.test, 10.1.2.3");
    await page.selectOption("[data-testid=c-via]", "root");
    await page.click("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=svc.internal.test", { timeout: 90_000 });
  });

  await scene("inter", "One signature mints an intermediate. Then issuing is free.", async () => {
    await page.click("[data-testid=make-inter]");
    await page.waitForSelector("text=software intermediate ready", { timeout: 90_000 });
    await page.fill("[data-testid=c-cn]", "api.internal.test");
    await page.click("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=api.internal.test", { timeout: 60_000 });
    await page.screenshot({ path: join(shots, "05-certificates.png"), fullPage: true });
  });

  let verifyText = "";
  await scene("verify", "OpenSSL independently verifies both chains", async () => {
    const [dlRoot] = await Promise.all([page.waitForEvent("download"), page.click("[data-testid=dl-root]")]);
    const rootPath = join(work, "root.pem");
    await dlRoot.saveAs(rootPath);
    const rows = page.locator("[data-testid=cert-list] li");
    const lines: string[] = [];
    for (let i = 0; i < (await rows.count()); i++) {
      const row = rows.nth(i);
      const name = (await row.locator(".title").textContent())!;
      const [dl] = await Promise.all([page.waitForEvent("download"), row.getByText("Full chain").click()]);
      const chain = join(work, `${i}.chain.pem`);
      await dl.saveAs(chain);
      const certs = readFileSync(chain, "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!.map((c) => c + "\n");
      writeFileSync(join(work, `${i}.leaf.pem`), certs[0]!);
      writeFileSync(join(work, `${i}.mid.pem`), certs.slice(1).join(""));
      const r = execFileSync("openssl", ["verify", "-CAfile", rootPath, "-untrusted", join(work, `${i}.mid.pem`), join(work, `${i}.leaf.pem`)], { encoding: "utf8" });
      lines.push(`$ openssl verify -CAfile root.pem ${name}.pem`, `${name}.pem: ${r.includes("OK") ? "OK" : "FAILED"}`, "");
    }
    verifyText = lines.join("\n");
    await page.setContent(`<body style="margin:0;background:#0d0a16;color:#9dff3a;font:22px ui-monospace,Menlo,monospace;padding:60px"><pre>${verifyText.replace(/</g, "&lt;")}</pre></body>`);
    await caption(page, "OpenSSL independently verifies both chains");
    await page.screenshot({ path: join(shots, "06-openssl.png") });
  });

  await scene("cost", "Signatures are counted: unlock 1, root-signed cert 1, intermediate cert 0", async () => {
    await page.goto("/");
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 60_000 });
    await page.click("[data-testid=tab-settings]");
    await sleep(500);
    await page.screenshot({ path: join(shots, "07-settings-cost.png") });
  });

  await scene("outro", "Frankenvault. Built with Kiro Crew. #KiroweenHackathon26", async () => {
    await page.setContent(`<body style="margin:0;background:#0d0a16;color:#ece8f7;font:28px system-ui;display:grid;place-items:center;height:100vh;text-align:center"><div><h1 style="font:64px Georgia;color:#9dff3a">Frankenvault</h1><p>Passkey -> Turnkey enclave -> vault key + CA signatures</p><p style="color:#a79fc2">Zero-knowledge vault | Enclave-backed CA | Honest costs</p></div></body>`);
    await caption(page, "Frankenvault. Built with Kiro Crew. #KiroweenHackathon26");
  });

  const total = (Date.now() - t0) / 1000;
  const pageVideo = page.video()!;
  await ctx.close();
  const webm = await pageVideo.path();
  await browser.close();
  server.kill();

  // Mix narration at recorded offsets.
  const inputs: string[] = ["-i", webm];
  const filters: string[] = [];
  marks.forEach((m, i) => {
    inputs.push("-i", audio[m.key]!.file);
    const ms = Math.round(m.at * 1000);
    filters.push(`[${i + 1}:a]adelay=${ms}|${ms}[a${i}]`);
  });
  const mix = marks.map((_, i) => `[a${i}]`).join("") + `amix=inputs=${marks.length}:normalize=0[aout]`;
  const mp4 = join(out, "frankenvault-demo.mp4");
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", ...inputs, "-filter_complex", [...filters, mix].join(";"), "-map", "0:v", "-map", "[aout]", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "medium", "-crf", "23", "-c:a", "aac", "-shortest", mp4]);
  console.log(`recorded ${total.toFixed(0)}s -> ${mp4}`);
  writeFileSync(join(out, "marks.json"), JSON.stringify(marks, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
