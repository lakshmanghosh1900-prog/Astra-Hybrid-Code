"use client";

import { useDashboardIdentity } from "./AuthGate";
import { canAccessAuditAndCost } from "../lib/roles";
import { AuditPage } from "./AuditPage";

export function AuditRoute() {
  const { role } = useDashboardIdentity();
  return canAccessAuditAndCost(role)
    ? <AuditPage />
    : <main className="p-6"><p role="alert">[ERROR 403] RBAC_DENIED: Action not permitted</p></main>;
}
