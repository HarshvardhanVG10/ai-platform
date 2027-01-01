// Agent capacity: how far one run may go, and who may raise the limits.
//
// "Full capacity" does not mean "unlimited". An agent gets a generous default (many tool steps, several minutes, a few dollars),
// a builder may set any value up to that default, and only a department or platform admin may go higher, up to a ceiling the
// platform owner sets in the environment. Budgets, rate limits and every security gate apply on top at every step.
import { config } from "./config.js";
import { canonical } from "./audit.js";

export const LIMIT_FIELDS = [
  { key: "maxSteps", col: "max_steps", def: "defaultSteps", max: "maxSteps", unit: "tool steps", int: true },
  { key: "maxRunUsd", col: "max_run_usd", def: "defaultRunUsd", max: "maxRunUsd", unit: "US dollars per run", int: false },
  { key: "maxSeconds", col: "max_seconds", def: "defaultSeconds", max: "maxSeconds", unit: "seconds per run", int: true },
  { key: "maxOutputTokens", col: "max_output_tokens", def: "defaultOutputTokens", max: "maxOutputTokens", unit: "output tokens per answer", int: true },
];

/** The limits a run actually gets: the agent's own values, clamped to the platform ceilings; anything unset takes the default. */
export function effectiveLimits(agent) {
  const L = config.agents;
  const pick = (col, def, max) => Math.min(max, Math.max(def === "defaultRunUsd" ? 0.001 : 1, agent?.[col] ?? L[def]));
  return {
    maxSteps: pick("max_steps", "defaultSteps", L.maxSteps),
    maxRunUsd: pick("max_run_usd", "defaultRunUsd", L.maxRunUsd),
    maxSeconds: pick("max_seconds", "defaultSeconds", L.maxSeconds),
    maxOutputTokens: pick("max_output_tokens", "defaultOutputTokens", L.maxOutputTokens),
    parallelTools: L.parallelTools,
    maxContinuations: L.maxContinuations,
  };
}

/** What the platform would give an agent with no settings of its own, and the ceilings. Shown in the editor. */
export const limitBounds = () => Object.fromEntries(LIMIT_FIELDS.map((f) => [f.key, { default: config.agents[f.def], max: config.agents[f.max], unit: f.unit }]));

/**
 * Validates limits a person submitted. `raw` may leave a field out or null ("use the default").
 * `current` = the agent's stored values (columns), so a builder who edits an agent that an admin had given higher limits
 * does not have to (and cannot) change them. Throws Error with a message that can be shown as-is.
 */
export function parseLimits(raw, user, current = null) {
  const out = {};
  const privileged = user.role === "admin" || user.role === "dept_admin";
  for (const f of LIMIT_FIELDS) {
    const v = raw?.[f.key];
    if (v === undefined || v === null || v === "") { out[f.col] = null; continue; }
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0 || (f.int && !Number.isInteger(n))) throw new Error(`${f.key} must be a positive ${f.int ? "whole " : ""}number (${f.unit})`);
    const max = config.agents[f.max], def = config.agents[f.def];
    if (n > max) throw new Error(`${f.key} cannot be more than ${max} (${f.unit}); that ceiling is set by the platform owner`);
    if (n > def && !privileged && n !== current?.[f.col]) throw new Error(`Only a department or platform admin can set ${f.key} above ${def} (${f.unit})`);
    out[f.col] = n;
  }
  return out;
}

export const limitsJson = (agent) => JSON.stringify(Object.fromEntries(LIMIT_FIELDS.map((f) => [f.key, agent[f.col] ?? null])));

/** Limits for a system that calls the compatible API: its own settings inside the platform ceilings. */
export function systemCapacity(system) {
  const S = config.systemLimits;
  return {
    ratePerMin: Math.min(S.maxRatePerMin, system.rate_limit_per_min ?? config.rateLimitPerMin),
    maxConcurrent: Math.min(S.maxConcurrent, system.max_concurrent ?? config.maxConcurrentStreams),
    maxRunUsd: Math.min(config.agents.maxRunUsd, system.max_run_usd ?? config.agents.maxRunUsd),
  };
}

/** Runs fn over items with at most `n` in flight; results keep the order of `items`. */
export async function mapLimit(items, n, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) { const i = next++; results[i] = await fn(items[i], i); }
  }));
  return results;
}

/**
 * Spots an agent stuck in a loop: the same tool called with the same arguments again and again.
 * The third identical call is not run (the model is told, and usually changes course); the fourth ends the run.
 */
export class LoopGuard {
  seen = new Map();
  check(name, input) {
    const k = `${name}|${canonical(input ?? {})}`;
    const n = (this.seen.get(k) ?? 0) + 1;
    this.seen.set(k, n);
    return n >= 4 ? "halt" : n === 3 ? "nudge" : "run";
  }
}
