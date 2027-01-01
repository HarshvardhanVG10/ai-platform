// Container health probe: succeeds if /healthz answers. Tries http first (proxy mode), then https (native TLS).
// Certificate verification is skipped ONLY because this probe talks to the server on its own loopback port.
import http from "node:http";
import https from "node:https";

const port = Number(process.env.PORT) || 3000;
const probe = (lib) => new Promise((resolve) => {
  const req = lib.get({ host: "127.0.0.1", port, path: "/healthz", timeout: 3000, rejectUnauthorized: false }, (res) => { res.resume(); resolve(res.statusCode === 200); });
  req.on("error", () => resolve(false));
  req.on("timeout", () => { req.destroy(); resolve(false); });
});
process.exit((await probe(http)) || (await probe(https)) ? 0 : 1);
