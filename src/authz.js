// Roles and tenancy scoping.
//   admin       platform administrator: everything, all departments
//   dept_admin  runs one department: its teams, users, agents and systems; cannot touch other departments or platform settings
//   auditor     read-only access to audit data (all departments, or one if the account is attached to a department)
//   builder     registers MCP servers, proposes agents and systems (needs approval)
//   user        chats within their team's policy
import { config } from "./config.js";
import { db } from "./db.js";

export const ROLES = ["admin", "dept_admin", "auditor", "builder", "user"];
export const CHAT_ROLES = ["user", "builder", "dept_admin", "admin"];
export const BUILD_ROLES = ["builder", "dept_admin", "admin"];
export const MANAGE_ROLES = ["dept_admin", "admin"];
export const OBSERVE_ROLES = ["auditor", "dept_admin", "admin"];
/** Roles a department admin may hand out. */
export const DEPT_GRANTABLE = ["user", "builder"];

/**
 * Do this person's own submissions (agents, systems) skip the approval queue?
 * Platform admins always do. Department admins do too, unless four-eyes is required (the production default),
 * in which case someone else must approve.
 */
export const autoApprove = (user) => user.role === "admin" || (user.role === "dept_admin" && !config.requireFourEyes);

/**
 * May this person approve this submission? Nobody approves their own, except a platform admin (break-glass, logged).
 * Four-eyes also covers the work of accounts you created yourself: otherwise a department admin could create a builder
 * with a password they know, submit as that builder, and approve it.
 */
export function canDecide(user, item) {
  if (user.role === "admin") return true;
  if (user.role !== "dept_admin" || item.department_id !== user.department_id) return false;
  if (!config.requireFourEyes) return true;
  if (item.owner_id === user.id) return false;
  const owner = item.owner_id ? db.prepare("SELECT created_by FROM users WHERE id = ?").get(item.owner_id) : null;
  return owner?.created_by !== user.id;
}

/** null = sees every department; otherwise the only department id the caller may see (-1 = nothing). */
export function deptScope(user) {
  if (user.role === "admin") return null;
  if (user.role === "auditor" && user.department_id == null) return null;
  return user.department_id ?? -1;
}
export const inScope = (scope, departmentId) => scope === null || scope === departmentId;

/** SQL fragment + args restricting a query to the caller's department. */
export function scopeSql(scope, col = "department_id") {
  return scope === null ? { sql: "", args: [] } : { sql: ` AND ${col} = ?`, args: [scope] };
}
