// Envelope encryption for anything secret we must store (MCP credentials, ...) and the key ring behind it.
//
//   PLATFORM_MASTER_KEY            "<id>:<base64 of 32 bytes>"  (or just the base64; id defaults to k1)
//   PLATFORM_MASTER_KEY_PREVIOUS   comma-separated older keys, still accepted for decryption (rotation)
//
// Sealed format: v1:<keyId>:<iv>:<tag>:<ciphertext>   (AES-256-GCM, random 96-bit IV, base64url)
// Each value is bound to a context string (AAD) such as "mcp_server:12", so a ciphertext copied into another
// row fails to decrypt. Purpose keys are derived from the master key with HKDF, so one key never serves two jobs.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config, isProd } from "./config.js";

function parseEntry(raw, fallbackId) {
  const s = String(raw).trim();
  const i = s.indexOf(":");
  const id = i > 0 ? s.slice(0, i) : fallbackId;
  const key = Buffer.from(i > 0 ? s.slice(i + 1) : s, "base64");
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(id)) throw new Error(`Master key id "${id}" must be 1-32 chars of [A-Za-z0-9_-]`);
  if (key.length === 32 && new Set(key).size < 8) throw new Error(`Master key "${id}" has almost no randomness (all zero or repeated bytes). Generate a real one.`);
  if (key.length !== 32) throw new Error(`Master key "${id}" must be exactly 32 bytes (base64). Generate one with: node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"`);
  return { id, key };
}

function loadRing() {
  const ring = new Map();
  let current;
  if (process.env.PLATFORM_MASTER_KEY) {
    current = parseEntry(process.env.PLATFORM_MASTER_KEY, "k1");
  } else if (isProd) {
    throw new Error("PLATFORM_MASTER_KEY is required in production");
  } else {
    // Development convenience only: a key file next to the database (or an ephemeral key for :memory:).
    if (config.dbFile === ":memory:") {
      current = { id: "dev", key: crypto.randomBytes(32) };
    } else {
      const f = path.join(path.dirname(config.dbFile), "dev-master.key");
      if (!fs.existsSync(f)) {
        fs.mkdirSync(path.dirname(f), { recursive: true });
        fs.writeFileSync(f, crypto.randomBytes(32).toString("base64"), { mode: 0o600 });
        console.warn(`[vault] No PLATFORM_MASTER_KEY set: generated a development key at ${f}. Do not use this in production.`);
      }
      current = parseEntry(`dev:${fs.readFileSync(f, "utf8")}`, "dev");
    }
  }
  ring.set(current.id, current.key);
  for (const e of (process.env.PLATFORM_MASTER_KEY_PREVIOUS ?? "").split(",").filter((x) => x.trim())) {
    const { id, key } = parseEntry(e, "old");
    if (ring.has(id)) throw new Error(`Duplicate master key id "${id}"`);
    ring.set(id, key);
  }
  return { currentId: current.id, ring };
}

const { currentId, ring } = loadRing();
export const currentKeyId = currentId;

const derived = new Map();
function purposeKey(kid, purpose) {
  const k = `${kid}|${purpose}`;
  if (!derived.has(k)) {
    const master = ring.get(kid);
    if (!master) throw new Error(`Unknown master key id "${kid}" (is it still listed in PLATFORM_MASTER_KEY_PREVIOUS?)`);
    derived.set(k, Buffer.from(crypto.hkdfSync("sha256", master, Buffer.alloc(0), `ai-platform/${purpose}`, 32)));
  }
  return derived.get(k);
}

export function seal(plaintext, context = "") {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", purposeKey(currentId, "seal"), iv);
  c.setAAD(Buffer.from(context));
  const ct = Buffer.concat([c.update(String(plaintext), "utf8"), c.final()]);
  return ["v1", currentId, iv.toString("base64url"), c.getAuthTag().toString("base64url"), ct.toString("base64url")].join(":");
}

export function open(sealed, context = "") {
  const [ver, kid, iv, tag, ct] = String(sealed).split(":");
  if (ver !== "v1" || !ct) throw new Error("Not a sealed value");
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", purposeKey(kid, "seal"), Buffer.from(iv, "base64url"));
    d.setAAD(Buffer.from(context));
    d.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([d.update(Buffer.from(ct, "base64url")), d.final()]).toString("utf8");
  } catch (e) {
    if (String(e.message).startsWith("Unknown master key")) throw e;
    throw new Error("Could not decrypt value (wrong key, wrong context, or tampered data)");
  }
}

/** True when the value was sealed with an older key and should be re-sealed with the current one. */
export const needsReseal = (sealed) => String(sealed).split(":")[1] !== currentId;

/** HMAC used for the tamper-evident audit chain. The key id is stored beside each entry so old entries stay verifiable. */
export function hmac(kid, data) {
  return crypto.createHmac("sha256", purposeKey(kid, "audit")).update(data).digest("hex");
}
