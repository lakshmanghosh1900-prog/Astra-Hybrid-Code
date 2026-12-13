import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TaskDashboardPage } from "../components/TaskDashboardPage";
import { TaskDetailPage } from "../components/TaskDetailPage";
import { AuditPage } from "../components/AuditPage";
import { CostPage } from "../components/CostPage";
import { taskEstimate } from "../lib/api";

vi.mock("../components/AuthGate", () => ({ useDashboardIdentity: () => ({ role: "reviewer" }) }));

const task = { id: "task-1", prompt: "Review change", repo_path: "project", risk: "T2", state: "awaiting_approval", tokens: 25 };
const report = { records: 1, prompt_tokens: 80, completion_tokens: 20, total_tokens: 100, estimated_cost: "0.4",
  models: [{ model: "local", prompt_tokens: 80, completion_tokens: 20, estimated_cost: "0.4" }] };

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

function serve(handle: (path: string, options: RequestInit) => Response) {
  const mock = vi.fn((url: string, options: RequestInit) => {
    const path = url.replace("/api/proxy/api/v1", "");
    return Promise.resolve(handle(path, options));
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

it("test_dashboard_task_list_renders", async () => {
  serve(() => Response.json([{ ...task, state: "succeeded" }]));
  render(<TaskDashboardPage role="developer" />);
  expect(await screen.findByRole("link", { name: /Review change/ })).toHaveAttribute("href", "/tasks/task-1");
  expect(screen.getByText("Completed")).toBeVisible();
});

it("test_dashboard_task_detail_sse_updates", async () => {
  let state = "editing";
  const requests = serve((path) => {
    if (path.endsWith("after=0")) return new Response('id: 7\nevent: progress\ndata: {"action":"editing"}\n\n');
    if (path.endsWith("after=7")) {
      state = "succeeded";
      return new Response('id: 8\nevent: completed\ndata: {"action":"verified"}\n\n');
    }
    return Response.json({ ...task, state, diff: "" });
  });
  render(<TaskDetailPage taskId={task.id} role="viewer" />);
  expect(await screen.findByText("Running")).toBeVisible();
  expect(await screen.findByText("Completed", {}, { timeout: 3500 })).toBeVisible();
  expect(screen.getByText("#8")).toBeVisible();
  const resumed = requests.mock.calls.find(([url]) => url.endsWith("after=7"));
  expect(new Headers(resumed?.[1].headers).get("Last-Event-ID")).toBe("7");
});

it("test_dashboard_approval_workflow", async () => {
  const second = { ...task, id: "task-2" };
  const requests = serve((path) => {
    if (path.endsWith("/approve")) return Response.json({ ...task, state: "context_built" });
    if (path.endsWith("/deny")) return Response.json({ ...second, state: "blocked" });
    if (path.includes("events")) return new Response("");
    return Response.json([task, second]);
  });
  render(<TaskDashboardPage role="operator" />);
  fireEvent.click((await screen.findAllByText("Approve"))[0]);
  expect(await screen.findByText("Approved")).toBeVisible();
  expect(screen.getByText("Deny")).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Deny reason for task-2"), { target: { value: "Scope" } });
  fireEvent.click(screen.getByText("Deny"));
  expect(await screen.findByText("Failed")).toBeVisible();
  expect(requests.mock.calls.filter(([, options]) => options.method === "POST").map(([url]) => url))
    .toEqual(["/api/proxy/api/v1/tasks/task-1/approve", "/api/proxy/api/v1/tasks/task-2/deny"]);
});

it("test_dashboard_audit_viewer_shows_verified", async () => {
  serve((path) => Response.json(path.endsWith("verify") ? { verified: true, ledger_events: 1, audit_events: 1 }
    : [{ sequence: 1, actor: "ops", action: "submit", decision: "accepted" }]));
  render(<AuditPage />);
  expect(await screen.findByText("VERIFIED")).toBeVisible();
  expect(await screen.findByText("ops")).toBeVisible();
});

it("test_dashboard_cost_monitor_shows_tokens", async () => {
  serve((path) => Response.json(path.endsWith("report") ? report : [task]));
  render(<CostPage />);
  expect(await screen.findByText("100")).toBeVisible();
  expect(screen.getByText("local")).toBeVisible();
  expect(await screen.findByText("0.100000")).toBeVisible();
  expect(taskEstimate(25, { ...report, total_tokens: 0 })).toBe("Rate unavailable");
  expect(taskEstimate(25, { ...report, estimated_cost: "-1" })).toBe("Rate unavailable");
});

it("test_dashboard_rbac_viewer_cannot_approve", async () => {
  serve((path) => path.includes("events") ? new Response("") : Response.json([task]));
  render(<TaskDashboardPage role="viewer" />);
  expect(await screen.findByText("Pending")).toBeVisible();
  expect(screen.queryByText("Approve")).toBeNull();
  expect(screen.queryByText("Deny")).toBeNull();
});

it("test_dashboard_rbac_403_handling", async () => {
  serve(() => Response.json({ detail: "REA gate denied: R2 private details" }, { status: 403 }));
  render(<TaskDashboardPage role="admin" />);
  expect(await screen.findByRole("alert")).toHaveTextContent(/403.*REA.*R2/);
  expect(document.body).not.toHaveTextContent("private details");
});

it("test_dashboard_no_secrets_in_ui", async () => {
  serve((path) => path.includes("events") ? new Response("") : Response.json({ ...task,
    prompt: "Bearer hidden-value", diff: "api_key=hidden-value", plan: { signature: "hidden-value" },
    private_key: "hidden-value", execution: "queued" }));
  render(<TaskDetailPage taskId={task.id} role="viewer" />);
  await waitFor(() => expect(document.body).toHaveTextContent("queued"));
  expect(document.body.innerHTML).not.toMatch(/hidden-value|signature|private_key/);
  expect(screen.queryByText("Cancel task")).toBeNull();
});

it("test_dashboard_tampered_ledger", async () => {
  serve((path) => path.endsWith("verify") ? Response.json({ detail: "audit ledger verification failed" }, { status: 403 }) : Response.json([]));
  render(<AuditPage />);
  expect(await screen.findByText("TAMPERED")).toBeVisible();
});
