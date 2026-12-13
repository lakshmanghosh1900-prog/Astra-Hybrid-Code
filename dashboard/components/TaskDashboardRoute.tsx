"use client";

import { useDashboardIdentity } from "./AuthGate";
import { TaskDashboardPage } from "./TaskDashboardPage";

export function TaskDashboardRoute() {
  const { role } = useDashboardIdentity();
  return <TaskDashboardPage role={role} />;
}
