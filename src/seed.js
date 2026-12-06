import crypto from "node:crypto";
import { db, now, logEvent } from "./db.js";
import { hashPassword } from "./auth.js";
import { providerName } from "./llm.js";

// Starting prices in USD per million tokens. They are only a convenience: edit them in the
// admin console so they match what your Azure / Anthropic invoice actually charges.
const KNOWN = {
  "claude-opus-5-5": [4, 20], "claude-opus-5": [5, 25], "claude-sonnet-5-5": [2, 10],
  "claude-sonnet-5": [2, 10], "claude-haiku-5-5": [0.1, 0.5],
};
function guessPrice(name) {
  if (KNOWN[name]) return KNOWN[name];
  if (/opus/i.test(name)) return [5, 25];
  if (/sonnet/i.test(name)) return [2, 10];
  if (/haiku/i.test(name)) return [0.1, 0.5];
  return [0, 0]; // unknown deployment: admin must set a price or cost will show as $0
}

export function seed() {
  // Model catalogue: FOUNDRY_MODELS on Foundry (deployment names), otherwise the standard Claude IDs.
  const fromEnv = process.env.FOUNDRY_MODELS?.split(",").map((s) => s.trim()).filter(Boolean);
  const deployments = providerName === "foundry" && fromEnv?.length ? fromEnv : Object.keys(KNOWN).slice(0, 3);
  const insModel = db.prepare("INSERT OR IGNORE INTO models (deployment, label, input_price_per_mtok, output_price_per_mtok) VALUES (?,?,?,?)");
  for (const d of deployments) insModel.run(d, d, ...guessPrice(d));

  if (db.prepare("SELECT COUNT(*) AS n FROM users").get().n > 0) return;

  // First run: a Default team that may use every model, plus the first admin account.
  const team = Number(db.prepare("INSERT INTO teams (name) VALUES ('Default')").run().lastInsertRowid);
  for (const m of db.prepare("SELECT id FROM models").all()) db.prepare("INSERT INTO team_models VALUES (?,?)").run(team, m.id);

  const username = process.env.ADMIN_USERNAME || "admin";
  const generated = !process.env.ADMIN_PASSWORD;
  const password = process.env.ADMIN_PASSWORD || crypto.randomBytes(12).toString("base64url");
  db.prepare("INSERT INTO users (username, password_hash, role, team_id, created_at) VALUES (?,?,?,?,?)")
    .run(username, hashPassword(password), "admin", team, now());
  logEvent("system", "bootstrap", username);

  console.log("\n  First run: created admin account");
  console.log(`    username: ${username}`);
  console.log(generated ? `    password: ${password}   <- shown once, change it in Users` : "    password: (from ADMIN_PASSWORD)");
  console.log("");
}
