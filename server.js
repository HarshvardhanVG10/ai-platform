import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadUser } from "./src/auth.js";
import { api } from "./src/api.js";
import { seed } from "./src/seed.js";
import { providerName } from "./src/llm.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;

seed();

const app = express();
app.disable("x-powered-by");

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'");
  // CSRF defence in depth (cookies are also SameSite=Strict): reject cross-origin writes.
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method) && req.headers.origin) {
    let host = "";
    try { host = new URL(req.headers.origin).host; } catch { /* malformed origin */ }
    if (host !== req.headers.host) return res.status(403).json({ error: "Cross-origin request blocked" });
  }
  next();
});

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(here, "public")));
app.use("/api", loadUser, api);
app.use("/api", (_req, res) => res.status(404).json({ error: "Not found" }));

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  if (status >= 500) console.error(err);
  if (res.headersSent) return res.end();
  res.status(status).json({ error: status >= 500 ? "Internal error" : err.message });
});

app.listen(PORT, () => {
  console.log(`AI platform running at http://localhost:${PORT}  (model provider: ${providerName})`);
});
