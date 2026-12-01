/**
 * End-to-end test against REAL Turnkey with a virtual passkey (WebAuthn via CDP).
 * Usage: TURNKEY_CREDENTIALS_DIR=... TURNKEY_API_BASE_URL=... npm run e2e
 * Verifies: signup, unlock determinism, vault CRUD, CA creation, enclave-signed and
 * intermediate-signed certificates, and an independent `openssl verify` of the chain.
 */
import { chromium, type Page, type CDPSession } from "playwright";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = Number(process.env.E2E_PORT ?? 8799);
const base = `http://localhost:${PORT}`;
const work = mkdtempSync(join(process.env.KIROCREW_SCRATCH ?? tmpdir(), "fv-e2e-"));
const log = (m: string) => console.log(`[e2e] ${m}`);
function assert(c: unknown, m: string): asserts c {
  if (!c) throw new Error("ASSERT: " + m);
}

export async function attachAuthenticator(page: Page): Promise<CDPSession> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return cdp;
}

async function main() {
  const server = spawn("npx", ["tsx", "src/server/index.ts"], {
    env: { ...process.env, PORT: String(PORT), FV_DB: join(work, "e2e.db"), FV_STATIC_DIR: "dist", HOST: "127.0.0.1" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise<void>((res, rej) => {
    server.stdout.on("data", (d: Buffer) => { process.stdout.write(d); if (d.toString().includes("listening")) res(); });
    server.on("exit", (c) => rej(new Error("server exited " + c)));
    setTimeout(() => rej(new Error("server start timeout")), 30_000);
  });

  const browser = await chromium.launch();
  const ctx = await browser.newContext({ acceptDownloads: true, baseURL: base });
  const page = await ctx.newPage();
  page.on("pageerror", (e) => console.error("[pageerror]", e.message));
  page.on("console", (m) => { if (m.type() === "error") console.error("[console]", m.text()); });
  await attachAuthenticator(page);

  try {
    await page.goto("/");
    log("sign up");
    await page.fill("#uname", "e2e-" + Date.now());
    await page.check("#trust");
    await page.click("[data-testid=create]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 60_000 });

    log("add a login");
    await page.click("[data-testid=new-login]");
    await page.fill("#f-title", "Example Bank");
    await page.fill("#f-user", "frank@example.com");
    await page.click("[data-testid=generate]");
    const pw = await page.inputValue("#f-pass");
    assert(pw.length === 20, "generated password length");
    await page.click("[data-testid=save-item]");
    await page.waitForSelector("text=Example Bank");

    log("lock and unlock (derives the same key again via the enclave)");
    await page.click("[data-testid=lock]");
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("text=Example Bank", { timeout: 60_000 });
    await page.click("text=Example Bank");
    assert((await page.inputValue("#f-pass")) === pw, "password survives lock/unlock");
    await page.keyboard.press("Escape");

    log("raise CA");
    await page.click("[data-testid=tab-certs]");
    await page.click("[data-testid=create-ca]");
    await page.waitForSelector("[data-testid=dl-root]", { timeout: 90_000 });

    log("issue enclave-signed cert");
    await page.fill("[data-testid=c-cn]", "svc.internal.test");
    await page.fill("#c-sans", "svc.internal.test, 10.1.2.3");
    await page.selectOption("[data-testid=c-via]", "root");
    await page.click("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=svc.internal.test", { timeout: 90_000 });

    log("make intermediate and issue a free cert");
    await page.click("[data-testid=make-inter]");
    await page.waitForSelector("text=software intermediate ready", { timeout: 90_000 });
    await page.fill("[data-testid=c-cn]", "api.internal.test");
    await page.click("[data-testid=issue]");
    await page.waitForSelector("[data-testid=cert-list] >> text=api.internal.test", { timeout: 60_000 });

    log("verify with OpenSSL");
    const [dlRoot] = await Promise.all([page.waitForEvent("download"), page.click("[data-testid=dl-root]")]);
    const rootPath = join(work, "root.pem");
    await dlRoot.saveAs(rootPath);
    const rows = page.locator("[data-testid=cert-list] .certrow");
    for (let i = 0; i < (await rows.count()); i++) {
      const row = rows.nth(i);
      const name = (await row.locator(".title").textContent())!;
      const [dl] = await Promise.all([page.waitForEvent("download"), row.getByText("Full chain").click()]);
      const chain = join(work, `${name}.chain.pem`);
      await dl.saveAs(chain);
      const pem = readFileSync(chain, "utf8");
      const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!.map((c) => c + "\n");
      const leafPath = join(work, `${name}.leaf.pem`);
      writeFileSync(leafPath, certs[0]!);
      const untrusted = join(work, `${name}.inter.pem`);
      writeFileSync(untrusted, certs.slice(1).join(""));
      const out = execFileSync("openssl", ["verify", "-CAfile", rootPath, "-untrusted", untrusted, leafPath], { encoding: "utf8" });
      assert(out.includes("OK"), `openssl verify ${name}: ${out}`);
      log(`  ${name}: ${out.trim().split("\n").pop()}`);
    }

    const sigs = await page.textContent("[data-testid=sigs]");
    log(`signature meter: ${sigs}`);

    log("trusted device: reload and unlock with no enclave signature");
    await page.reload();
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 30_000 });
    assert(((await page.textContent("[data-testid=sigs]")) ?? "").startsWith("0 "), "no signatures used by cached unlock");

    log("explicit lock forgets the device; next unlock needs the enclave again");
    await page.click("[data-testid=lock]");
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 60_000 });
    assert(((await page.textContent("[data-testid=sigs]")) ?? "").startsWith("1 "), "enclave used after explicit lock");
    log("add a backup passkey");
    await page.click("[data-testid=tab-settings]");
    await page.click("[data-testid=add-passkey]");
    await page.waitForSelector("text=Backup passkey added", { timeout: 60_000 });

    log("new device: forget local state, find the vault from the passkey alone");
    await page.click("[data-testid=lock]");
    await page.evaluate(() => localStorage.clear());
    await page.reload();
    await page.click("[data-testid=unlock]");
    await page.waitForSelector("[data-testid=new-login]", { timeout: 60_000 });
    await page.waitForSelector("text=Example Bank");
    log("PASS");
  } finally {
    await browser.close();
    server.kill();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
