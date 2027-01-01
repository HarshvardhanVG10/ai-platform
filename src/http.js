// Small shared helpers for route modules: errors, input validation, and "every admin route must declare who may call it".
import express from "express";

export class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export const bad = (m) => new HttpError(400, m);
export const notFound = (what) => new HttpError(404, `${what} not found`);
export const forbidden = (m = "Forbidden") => new HttpError(403, m);
export const must = (row, what) => { if (!row) throw notFound(what); return row; };

export const wrap = (fn) => async (req, res, next) => {
  try { await fn(req, res); } catch (e) { next(e); }
};

// ---- input helpers
export const str = (x, name, { min = 1, max = 200, optional = false } = {}) => {
  if (x == null && optional) return null;
  if (typeof x !== "string" || x.trim().length < min || x.length > max) throw bad(`${name} must be ${min}-${max} characters`);
  return x.trim();
};
export const money = (x, name) => {
  if (x === null || x === "" || x === undefined) return null;
  const n = Number(x);
  if (!Number.isFinite(n) || n < 0) throw bad(`${name} must be a number >= 0 (or empty for unlimited)`);
  return n;
};
export const price = (x, name) => {
  const n = Number(x);
  if (!Number.isFinite(n) || n < 0) throw bad(`${name} must be a number >= 0`);
  return n;
};
export const ids = (x, name) => {
  if (!Array.isArray(x) || !x.every((i) => Number.isInteger(i))) throw bad(`${name} must be an array of ids`);
  return x;
};
export const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 24);
export const limit = (q, dflt = 100) => Math.min(Math.max(parseInt(q) || dflt, 1), 500);

/**
 * A router whose every route must name its guard, so an endpoint can never be added without deciding who may call it.
 *   const platform = guarded(router, requireRole("admin"));   platform.post("/models", handler)
 */
export function guarded(router, guard) {
  const on = (method) => (path, handler) => router[method](path, guard, wrap(handler));
  return { get: on("get"), post: on("post"), put: on("put"), patch: on("patch"), delete: on("delete") };
}
export const newRouter = () => express.Router();
