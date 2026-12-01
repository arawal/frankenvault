import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { existsSync } from "node:fs";
import { loadConfig } from "./config.js";
import { Store } from "./store.js";
import { DevProvisioner, TurnkeyProvisioner } from "./provisioner.js";
import { createApp } from "./app.js";

const cfg = loadConfig();
const store = new Store(cfg.dbPath);
const provisioner = cfg.mode === "dev" ? new DevProvisioner() : new TurnkeyProvisioner(cfg);
const app = createApp({ cfg, store, provisioner });

if (existsSync(cfg.staticDir)) {
  app.use("/*", serveStatic({ root: cfg.staticDir }));
  app.get("*", serveStatic({ path: `${cfg.staticDir}/index.html` }));
}

serve({ fetch: app.fetch, port: cfg.port, hostname: cfg.host }, (i) => {
  console.log(`Frankenvault listening on http://${i.address}:${i.port} (mode: ${cfg.mode}, turnkey: ${cfg.mode === "turnkey" ? cfg.turnkeyBaseUrl : "n/a"})`);
});
