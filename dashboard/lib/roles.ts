export const DASHBOARD_ROLES = ["viewer", "developer", "reviewer", "operator", "admin"] as const;

export type DashboardRole = typeof DASHBOARD_ROLES[number];

export function isDashboardRole(value: unknown): value is DashboardRole {
  return typeof value === "string" && DASHBOARD_ROLES.includes(value as DashboardRole);
}

export function canMutateDashboard(role: DashboardRole): boolean {
  return role === "operator" || role === "admin";
}

export function canAccessAuditAndCost(role: DashboardRole): boolean {
  return role === "reviewer" || role === "operator" || role === "admin";
}
