import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Terminal } from "../components/Terminal";
import { AuditPage } from "../components/AuditPage";
import { CostPage } from "../components/CostPage";
import { AuditRoute } from "../components/AuditRoute";

let role = "operator";
vi.mock("../components/AuthGate", () => ({ useDashboardIdentity: () => ({ role }) }));
const task = { id: "one", state: "awaiting_approval", prompt: "Check tests", repo_path: ".", risk: "T2", model: "local", tokens: 25, max_tokens: 4096 };
let stream: ReadableStreamDefaultController<Uint8Array>;
const api = vi.fn(async (url: string, options: RequestInit) => {
  if (url.includes("/events?")) return new Response(new ReadableStream({ start(controller) { stream = controller; } }));
  if (url.endsWith("/verify")) return Response.json({ verified: true, ledger_events: 2, audit_events: 1 });
  if (url.endsWith("/audit/events")) return Response.json([{ sequence: 1, action: "submit", decision: "accepted" }]);
  if (options.method === "POST" && url.endsWith("/tasks")) return Response.json({ ...task, id: "two", prompt: "Created" });
  if (options.method === "POST") return Response.json({ ...task, state: "cancelled" });
  return Response.json(url.endsWith("/tasks") ? [task] : task);
});

beforeEach(() => {
  role = "operator";
  vi.stubGlobal("fetch", api);
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); api.mockClear(); });

it("test_dashboard_renders_opencode_style_layout", async () => {
  render(<Terminal />);
  expect(screen.getByRole("main")).toHaveClass("bg-zinc-950", "font-mono");
  expect(await within(screen.getByRole("complementary")).findByText("Check tests")).toBeVisible();
  expect(screen.getByRole("contentinfo")).toHaveTextContent(/local.*25\/4096 tokens.*Waiting/);
});

it("test_dashboard_task_stream_renders_sse", async () => {
  render(<Terminal />);
  const log = await screen.findByRole("log");
  expect(api.mock.calls[1][0]).toBe("/api/proxy/api/v1/tasks/one/events?after=0");
  const colors = { thought: "text-zinc-400", tool_call: "text-cyan-300", success: "text-green-400", error: "text-red-400" };
  for (const [index, [kind, color]] of Object.entries(colors).entries()) {
    await act(async () => {
      stream.enqueue(new TextEncoder().encode(`id: ${index + 1}\nevent: ${kind}\ndata: {"message":"line`));
      stream.enqueue(new TextEncoder().encode(`${index}"}\n\n`));
    });
    expect(within(log).getByText(kind).parentElement).toHaveClass(color);
    expect(log).toHaveTextContent(`line${index}`);
  }
  expect(log.children).toHaveLength(4);
});

it("test_dashboard_command_palette_opens", async () => {
  render(<Terminal />);
  await screen.findByRole("log");
  for (const key of ["metaKey", "ctrlKey"]) {
    fireEvent.keyDown(window, { key: "k", [key]: true });
    const modal = within(screen.getByRole("dialog"));
    expect(modal.getByText("[Approve]")).toBeEnabled();
    fireEvent.click(modal.getByText("[New task]"));
    expect(screen.getByLabelText("New task")).toHaveFocus();
  }
});

it("test_dashboard_rbac_viewer_hides_actions", async () => {
  role = "viewer";
  render(<Terminal />);
  await screen.findByRole("log");
  fireEvent.keyDown(window, { key: "k", ctrlKey: true });
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(screen.queryByText(/Approve|Deny|New task|Cancel/)).toBeNull();
});

it("test_dashboard_audit_verified_state", async () => {
  render(<AuditPage />);
  expect(await screen.findByText("VERIFIED")).toHaveClass("text-emerald-300");
  expect(screen.getByRole("table")).toHaveTextContent("accepted");
});

it("keeps developer read-only and skips restricted report requests", async () => {
  role = "developer";
  render(<><Terminal /><AuditRoute /><CostPage /></>);
  await screen.findByRole("log");
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(screen.queryByText(/Approve|Deny|Cancel/)).toBeNull();
  expect(screen.getAllByRole("alert")).toHaveLength(2);
  expect(api.mock.calls.some(([url]) => /audit|cost/.test(url))).toBe(false);
});

it.each([401, 403])("renders a red %i without private details", async (status) => {
  api.mockResolvedValueOnce(Response.json({ detail: "private" }, { status }));
  render(<Terminal />);
  expect(await screen.findByRole("alert")).toHaveClass("text-red-400");
  expect(screen.getByRole("alert").textContent).toBe(`[ERROR ${status}] RBAC_DENIED: Action not permitted`);
});

it("submits a prompt and switches streams as admin", async () => {
  role = "admin";
  render(<Terminal />);
  await screen.findByRole("log");
  fireEvent.change(screen.getByLabelText("New task"), { target: { value: "Run tests" } });
  fireEvent.click(screen.getByText("[Send]"));
  await screen.findByRole("heading", { name: "Created" });
  expect(api.mock.calls[1][1].signal?.aborted).toBe(true);
  expect(JSON.parse(String(api.mock.calls[2][1].body))).toEqual({ prompt: "Run tests", repo_path: "." });
  expect(api.mock.calls[3][0]).toContain("/two/events");
});

it.each(["Approve", "Deny", "Cancel"])("sends %s with independent approval context", async (action) => {
  render(<Terminal />);
  await screen.findByRole("log");
  fireEvent.change(screen.getByLabelText("Independent approver"), { target: { value: " ops-1 " } });
  const button = screen.getByRole("button", { name: `[${action}]` });
  if (action === "Deny") {
    fireEvent.click(button);
    expect(api.mock.calls).toHaveLength(2);
    fireEvent.change(screen.getByLabelText("Denial reason"), { target: { value: "Scope" } });
  }
  fireEvent.click(button);
  await screen.findByText("Cancelled");
  const [url, options] = api.mock.calls[2];
  expect(url).toBe(`/api/proxy/api/v1/tasks/one/${action.toLowerCase()}`);
  expect(JSON.parse(String(options.body))).toEqual({ approver_id: "ops-1", ...(action === "Deny" ? { reason: "Scope" } : {}) });
});
