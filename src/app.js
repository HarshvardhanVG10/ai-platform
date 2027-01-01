import express from "express";
import http from "node:http";
import https from "node:https";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { config } from "./config.js";
import { db } from "./db.js";
import { loadUser } from "./auth.js";
import { api } from "./api.js";
import { v1 } from "./proxy.js";
import { seed } from "./seed.js";
import { backfillLegacy } from "./audit.js";
import { providerName } from "./llm.js";

const here = path.dirname(fileURLToPath(import.meta.url));

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) {
    const t = config.trustProxy;
    app.set("trust proxy", /^\d+$/.test(t) ? Number(t) : t === "true" ? true : t); // only ever trust headers from proxies you name
  }

  app.use((req, res, next) => {
    req.id = crypto.randomUUID();
    res.setHeader("X-Request-Id", req.id);
    if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains"); // every HTTPS response, probes included
    next();
  });

  // Probes stay reachable over plain http on the internal network (a load balancer cannot do a TLS handshake with a probe).
  app.get("/healthz", (_req, res) => res.json({ ok: true }));
  app.get("/readyz", (_req, res) => { try { db.prepare("SELECT 1").get(); res.json({ ok: true }); } catch { res.status(503).json({ ok: false }); } });

  // Transport security: in production nothing is served over plain http.
  app.use((req, res, next) => {
    if (config.requireHttps && !req.secure) return res.status(426).type("text").send("HTTPS is required.");
    next();
  });

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
    res.setHeader("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
    if (req.path.startsWith("/api") || req.path.startsWith("/v1")) res.setHeader("Cache-Control", "no-store");
    // CSRF defence in depth (cookies are also SameSite=Strict): reject cross-origin writes from browsers.
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method) && req.headers.origin) {
      let host = "";
      try { host = new URL(req.headers.origin).host; } catch { /* malformed origin */ }
      // Behind a trusted proxy the browser-visible host may arrive as X-Forwarded-Host; believe it only when a proxy is configured.
      const expected = config.trustProxy && req.headers["x-forwarded-host"] ? String(req.headers["x-forwarded-host"]).split(",")[0].trim() : req.headers.host;
      if (host !== expected) return res.status(403).json({ error: "Cross-origin request blocked" });
    }
    next();
  });

  app.use("/v1", v1);                                 // key-authenticated compatible API; parses its own (larger) bodies
  app.use(express.json({ limit: "1mb" }));
  app.use(express.static(path.join(here, "..", "public")));
  app.use("/api", loadUser, api);
  app.use("/api", (_req, res) => res.status(404).json({ error: "Not found" }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, _next) => {
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
    if (status >= 500) console.error(`[${req.id}]`, err);
    if (res.headersSent) return res.end();
    const message = status >= 500 ? "Internal error" : err.type === "entity.parse.failed" ? "Invalid JSON" : err.message;
    res.status(status).json({ error: message, requestId: req.id });
  });
  return app;
}

export function start() {
  // A bug must not silently take the gateway down for every department, but a corrupted process must not limp on either.
  process.on("unhandledRejection", (err) => console.error("[unhandledRejection]", err));
  process.on("uncaughtException", (err) => { console.error("[uncaughtException]", err); process.exit(1); });
  const chained = backfillLegacy();
  if (chained.events || chained.requests) console.log(`Audit: chained ${chained.events} earlier events and ${chained.requests} earlier requests from before the audit chain existed.`);
  seed();
  const app = createApp();
  const { cert, key, clientCa, minVersion } = config.tls;
  const tls = cert && key;
  const server = tls
    ? https.createServer({
      cert: fs.readFileSync(cert), key: fs.readFileSync(key), minVersion,
      ...(clientCa ? { ca: fs.readFileSync(clientCa), requestCert: true, rejectUnauthorized: true } : {}), // mutual TLS
    }, app)
    : http.createServer(app);
  server.keepAliveTimeout = 65_000;   // longer than typical load-balancer idle timeouts
  server.headersTimeout = 20_000;
  server.listen(config.port, config.host, () => {
    console.log(`AI platform running at ${tls ? "https" : "http"}://${config.host === "0.0.0.0" ? "localhost" : config.host}:${config.port}  (model provider: ${providerName}, env: ${config.env})`);
    if (!tls && !config.isProd) console.log("  Note: serving plain http (development). Production requires TLS; see docs/ENTERPRISE-READINESS.md.");
  });

  const stop = (sig) => {
    console.log(`${sig} received, draining connections...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 30_000).unref();
  };
  process.on("SIGTERM", () => stop("SIGTERM"));
  process.on("SIGINT", () => stop("SIGINT"));
  return server;
}
