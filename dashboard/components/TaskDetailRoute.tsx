"use client";

import { useDashboardIdentity } from "./AuthGate";
import { TaskDetailPage } from "./TaskDetailPage";

export function TaskDetailRoute({ taskId }: { taskId: string }) {
  const { role } = useDashboardIdentity();
  return <TaskDetailPage taskId={taskId} role={role} />;
}
