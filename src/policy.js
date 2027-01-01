// Policy resolution: which DLP rules apply to a caller, and the data-classification scale.
import { db, getSetting } from "./db.js";
import { config } from "./config.js";
import { mergePolicies } from "./gates.js";

// Data classification. A model is approved up to a level; a tool server declares the sensitivity of the data it returns;
// a department has a clearance. Data may only flow "down" to a destination approved for at least its level.
export const LEVELS = ["public", "internal", "confidential", "restricted"];
export const levelName = (n) => LEVELS[n] ?? `level ${n}`;
export function parseLevel(x, name = "classification") {
  const n = typeof x === "string" && LEVELS.includes(x) ? LEVELS.indexOf(x) : Number(x);
  if (!Number.isInteger(n) || n < 0 || n >= LEVELS.length) throw new Error(`${name} must be one of ${LEVELS.join(", ")}`);
  return n;
}

const parse = (s) => { try { return s ? JSON.parse(s) : null; } catch { return null; } };

/** Deployment floor (env) tightened by the platform setting, then the department, then the team. */
export function globalPolicy() {
  return mergePolicies(config.dlpDefaults, getSetting("dlp_policy"));
}

export function effectivePolicy(user) {
  const dept = user.department_id ? db.prepare("SELECT dlp_policy FROM departments WHERE id = ?").get(user.department_id) : null;
  const team = user.team_id ? db.prepare("SELECT dlp_policy FROM teams WHERE id = ?").get(user.team_id) : null;
  return mergePolicies(globalPolicy(), parse(dept?.dlp_policy), parse(team?.dlp_policy));
}
