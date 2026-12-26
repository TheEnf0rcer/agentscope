import fs from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";

const SEEDED_FINDING = "Untrusted email content reached an outbound tool";
const E2E_TOKEN = "e2e-operator-token";
const E2E_OPERATOR = "E2E Operator";

async function signInViaApi(page: Page, operator = E2E_OPERATOR): Promise<void> {
  const response = await page.request.post("/api/v1/auth/login", { data: { token: E2E_TOKEN, operator } });
  expect(response.status()).toBe(200);
}

function trackPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() !== "error") return;
    const text = message.text();
    // A missing favicon is not served by the static export; ignore only that network noise.
    if (/favicon|Failed to load resource/i.test(text)) return;
    errors.push(`console: ${text}`);
  });
  return errors;
}

test.describe("AgentScope workbench", () => {
  test.beforeEach(async ({ context, page }) => {
    await context.clearCookies();
    await signInViaApi(page);
  });

  test("operator sign-in protects the workbench and sign out ends the session", async ({ page, context }) => {
    const errors = trackPageErrors(page);
    await context.clearCookies();
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Operator sign-in" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Security control room" })).toHaveCount(0);

    // A wrong token shows an error and keeps the dashboard closed.
    await page.getByLabel("Operator token").fill("wrong-operator-token");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("alert").filter({ hasText: /not valid/i })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Security control room" })).toHaveCount(0);

    // The right token with an operator name opens the workbench and shows who is signed in.
    await page.getByLabel("Operator token").fill(E2E_TOKEN);
    await page.getByLabel("Operator name (optional)").fill(E2E_OPERATOR);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Security control room" })).toBeVisible();
    await expect(page.getByText(E2E_OPERATOR).first()).toBeVisible();

    // Sign out returns to the sign-in screen, and deep links need sign-in again.
    await page.getByRole("button", { name: "Sign out" }).first().click();
    await expect(page.getByRole("heading", { name: "Operator sign-in" })).toBeVisible();
    await page.goto("/audit");
    await expect(page.getByRole("heading", { name: "Operator sign-in" })).toBeVisible();

    expect(errors).toEqual([]);
  });

  test("dashboard shows seeded metrics and approves the deferred call", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Security control room" })).toBeVisible();
    await expect(page.getByText("Connected MCP servers")).toBeVisible();
    await expect(page.getByText("Policy violations")).toBeVisible();
    // Seeded recent traffic is rendered from GET /api/v1/dashboard.
    await expect(page.locator('a[href*="/traffic/?traffic="]').first()).toBeVisible();

    // The seeded deferred email.send_email call is waiting for an operator decision.
    const decideResponse = page.waitForResponse(
      (response) => response.url().includes("/api/v1/approvals/") && response.url().endsWith("/decision") && response.request().method() === "POST",
    );
    const approve = page.getByRole("button", { name: "Approve", exact: true }).first();
    await expect(approve).toBeEnabled();
    await approve.click();
    expect((await decideResponse).status()).toBe(200);
    await expect(page.getByText("No calls waiting for review")).toBeVisible();

    // The approval decision is recorded in the audit log with the signed-in operator.
    await page.goto("/audit");
    await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
    await page.getByRole("button", { name: "Approved calls" }).click();
    const approvedRow = page.locator('tr[aria-label^="Audit entry approval.approved"]').first();
    await expect(approvedRow).toBeVisible();
    await expect(approvedRow).toContainText(E2E_OPERATOR);
    await expect(approvedRow).toContainText("email.send_email");

    expect(errors).toEqual([]);
  });

  test("audit log exports JSON and CSV files that respect the action filter", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/audit");
    await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();

    // Sign-in entries exist because each test signs in first; filter to them.
    await page.getByRole("button", { name: "Sign-ins" }).click();
    await expect(page.locator('tr[aria-label^="Audit entry auth.login"]').first()).toBeVisible();

    // Export JSON: attachment with the active filter echoed and only sign-in entries.
    const jsonDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export JSON" }).click();
    const jsonDownload = await jsonDownloadPromise;
    expect(jsonDownload.suggestedFilename()).toMatch(/^agentscope-audit-.*\.json$/);
    const report = JSON.parse(await fs.readFile(await jsonDownload.path(), "utf8"));
    expect(report.filters.action).toBe("auth.login");
    expect(report.total).toBeGreaterThanOrEqual(1);
    expect(report.items.length).toBe(report.total);
    expect(report.items.every((item: { action?: string }) => item.action === "auth.login")).toBe(true);
    expect(report.items.some((item: { actor?: string; target_type?: string }) => item.actor === E2E_OPERATOR && item.target_type === "operator")).toBe(true);

    // Export CSV: header row plus one data row per entry; filter applied.
    const csvDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export CSV" }).click();
    const csvDownload = await csvDownloadPromise;
    expect(csvDownload.suggestedFilename()).toMatch(/^agentscope-audit-.*\.csv$/);
    const csvRaw = await fs.readFile(await csvDownload.path(), "utf8");
    const lines = csvRaw.trim().split("\n");
    expect(lines[0]).toBe("id,timestamp,actor,action,target_type,target_id,summary,details,actor_id,actor_name,actor_verified,actor_source");
    expect(lines.length).toBe(report.total + 1);
    expect(lines.some((line) => line.includes("auth.login") && line.includes(E2E_OPERATOR) && line.includes("true"))).toBe(true);

    expect(errors).toEqual([]);
  });

  test("traffic inspector filters, inspects redacted headers and exports JSON", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/traffic");
    await expect(page.getByRole("heading", { name: "Traffic inspector" })).toBeVisible();
    await expect(page.locator('tr[aria-label^="Open traffic "]').first()).toBeVisible();

    // Search narrows the table to the seeded CRM lookup.
    await page.getByLabel("Search traffic").fill("crm.lookup_customer");
    const lookupRow = page.locator('tr[aria-label^="Open traffic crm.lookup_customer"]').first();
    await expect(lookupRow).toBeVisible();
    await expect(page.locator('tr[aria-label^="Open traffic "]')).toHaveCount(1);

    // Open the inspector sheet and check that headers were redacted at rest.
    await lookupRow.click();
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(/crm\.lookup_customer/).first()).toBeVisible();
    // The stored response body is redacted: the synthetic customer api_key is masked.
    await dialog.getByRole("tab", { name: /Response/ }).click();
    await expect(dialog.getByText(/REDACTED/).first()).toBeVisible();
    // The headers view is present and labelled as redacted at capture time.
    await dialog.getByRole("tab", { name: /Headers/ }).click();
    await expect(dialog.getByRole("heading", { name: "Request headers" })).toBeVisible();
    await expect(dialog.getByText("Redacted at capture time")).toBeVisible();
    await dialog.getByRole("button", { name: "Close panel" }).click();
    await expect(dialog).toBeHidden();

    // Clear the filter and export the full (redacted) traffic collection.
    await page.getByLabel("Clear search").click();
    // Search is debounced; wait for the unfiltered list (blocked email sends) before exporting.
    await expect(page.locator('tr[aria-label^="Open traffic email.send_email"]').first()).toBeVisible();
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export JSON" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/^agentscope-traffic-.*\.json$/);
    const filePath = await download.path();
    const raw = await fs.readFile(filePath, "utf8");
    const exported = JSON.parse(raw);
    expect(Array.isArray(exported.items)).toBe(true);
    expect(exported.total).toBeGreaterThanOrEqual(15);
    expect(exported.items.some((item: { tool_name?: string }) => item.tool_name === "email.send_email")).toBe(true);
    // The fake token written by the seeded memory scenario must never appear in exports.
    expect(raw).not.toContain("lab-fake-token-1234567890");

    expect(errors).toEqual([]);
  });

  test("inventory lists servers and advertised resources, prompts and tools", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/inventory");
    await expect(page.getByRole("heading", { name: "Tool inventory" })).toBeVisible();
    await expect(page.getByRole("region", { name: "MCP servers" })).toBeVisible();
    await expect(page.getByText("Mock Workspace (Streamable HTTP)").first()).toBeVisible();

    // Tools tab is active by default and includes the seeded tool catalog.
    await expect(page.getByText("email.send_email").first()).toBeVisible();
    await page.getByRole("tab", { name: /Resources/ }).click();
    await expect(page.getByText("mock://docs/DOC-001").first()).toBeVisible();
    await page.getByRole("tab", { name: /Prompts/ }).click();
    await expect(page.getByText("triage_ticket").first()).toBeVisible();
    await page.getByRole("tab", { name: /Memory/ }).click();
    await expect(page.getByText("mock-memory").first()).toBeVisible();
    await page.getByRole("tab", { name: /Tools/ }).click();

    // Inventory search finds a dangerous tool without invoking it.
    await page.getByLabel("Search inventory").fill("infra.delete_service");
    await expect(page.getByText("infra.delete_service").first()).toBeVisible();
    await expect(page.getByText("email.list_messages")).toHaveCount(0);

    expect(errors).toEqual([]);
  });

  test("execution graph renders a seeded trace and supports comparison", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/graph");
    await expect(page.getByRole("heading", { name: "Execution graph" })).toBeVisible();
    // A primary trace is selected automatically and rendered as React Flow nodes.
    await expect(page.locator(".react-flow__node").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("Event timeline")).toBeVisible();
    expect(await page.locator(".react-flow__node").count()).toBeGreaterThan(0);

    // Choose a second trace from the seeded set to activate comparison mode.
    await page.getByRole("combobox", { name: "Select comparison trace" }).click();
    await page
      .getByRole("option")
      .filter({ hasNotText: "No comparison" })
      .first()
      .click();
    await expect(page.getByText("Side-by-side comparison active")).toBeVisible();
    await expect(page.getByRole("button", { name: "Swap trace A and trace B" })).toBeEnabled();

    expect(errors).toEqual([]);
  });

  test("policy simulator denies untrusted outbound email and policy reload succeeds", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/policies");
    await expect(page.getByRole("heading", { name: "Policy & decisions" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Operating mode" })).toContainText(/Enforce/i);

    // Evaluate email.send_email as an analyst with untrusted content: dry-run must deny it.
    await page.getByRole("combobox", { name: "Tool to evaluate" }).click();
    await page.getByRole("option", { name: "email.send_email", exact: true }).click();
    await page.getByRole("combobox", { name: "Role to evaluate" }).click();
    await page.getByRole("option", { name: "analyst", exact: true }).click();
    await page.getByText("Treat arguments as untrusted content").click();
    await expect(page.getByRole("checkbox")).toBeChecked();
    await page.getByRole("button", { name: "Evaluate against policy" }).click();
    await expect(page.getByText("Dry-run result")).toBeVisible();
    await expect(page.getByText("untrusted_content_flow").first()).toBeVisible();
    await expect(page.getByText("No traffic, decision or approval is created.")).toBeVisible();

    // Reloading the unchanged policy file succeeds and keeps the previous snapshot on failure.
    const reloadResponse = page.waitForResponse(
      (response) => response.url().endsWith("/api/v1/policy/reload") && response.request().method() === "POST",
    );
    await page.getByRole("button", { name: "Reload policy" }).click();
    expect((await reloadResponse).status()).toBe(200);
    await expect(page.getByText("Policy active")).toBeVisible();

    // The policy reload is recorded in the audit log with the signed-in operator.
    await page.goto("/audit");
    await page.getByRole("button", { name: "Policy reloads" }).click();
    const reloadRow = page.locator('tr[aria-label^="Audit entry policy.reloaded"]').first();
    await expect(reloadRow).toBeVisible();
    await expect(reloadRow).toContainText(E2E_OPERATOR);
    await expect(reloadRow).toContainText(/policy\.yaml/);

    expect(errors).toEqual([]);
  });

  test("validation lab runs all 38 cases and reports a full pass", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/lab");
    await expect(page.getByRole("heading", { name: "Security regression lab" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Latest lab run summary" })).toBeVisible();
    await expect(page.getByText("Isolated synthetic environment")).toBeVisible();

    const runResponse = page.waitForResponse(
      (response) => response.url().endsWith("/api/v1/lab/run") && response.request().method() === "POST",
    );
    await page.getByRole("button", { name: /Run tests/ }).click();
    expect((await runResponse).status()).toBe(200);
    await expect(page.getByText("Validation finished · 38/38 cases passed")).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText("38 of 38 deterministic cases passed")).toBeVisible();

    expect(errors).toEqual([]);
  });

  test("findings triage updates status and exports safe HTML and JSON reports", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/findings");
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await expect(page.getByText("Cross-session memory access attempt blocked").first()).toBeVisible();
    const row = page.locator(`tr[aria-label="Open finding ${SEEDED_FINDING}"]`);
    await expect(row).toBeVisible();
    await expect(row).toContainText("Open");

    // Change the finding status from the detail sheet; the backend persists via PATCH.
    await row.click();
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText("Triage status")).toBeVisible();
    const patchResponse = page.waitForResponse(
      (response) => response.url().includes("/api/v1/findings/") && response.request().method() === "PATCH",
    );
    await dialog.getByRole("combobox", { name: "Finding status" }).click();
    await page.getByRole("option", { name: "Triaged", exact: true }).click();
    expect((await patchResponse).status()).toBe(200);
    await expect(dialog.getByText("Current: Triaged")).toBeVisible();
    await dialog.getByRole("button", { name: "Close panel" }).click();
    await expect(dialog).toBeHidden();
    await expect(row).toContainText("Triaged");

    // Self-contained HTML report: contains the finding, no scripts.
    const htmlDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export HTML" }).click();
    const htmlDownload = await htmlDownloadPromise;
    expect(htmlDownload.suggestedFilename()).toMatch(/^agentscope-findings-.*\.html$/);
    const htmlRaw = await fs.readFile(await htmlDownload.path(), "utf8");
    expect(htmlRaw.toLowerCase()).toContain("<!doctype html");
    expect(htmlRaw).toContain(SEEDED_FINDING);
    expect(htmlRaw.toLowerCase()).not.toContain("<script");
    expect(htmlRaw).not.toContain("lab-fake-token-1234567890");

    // JSON report: structured findings with the updated status.
    const jsonDownloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export JSON" }).click();
    const jsonDownload = await jsonDownloadPromise;
    expect(jsonDownload.suggestedFilename()).toMatch(/^agentscope-findings-.*\.json$/);
    const reportRaw = await fs.readFile(await jsonDownload.path(), "utf8");
    const report = JSON.parse(reportRaw);
    // The seeded database also contains provenance and lab-run findings.
    expect(report.total).toBeGreaterThanOrEqual(2);
    expect(report.findings).toHaveLength(report.total);
    const updated = report.findings.find((finding: { title?: string }) => finding.title === SEEDED_FINDING);
    expect(updated?.status).toBe("triaged");

    expect(errors).toEqual([]);
  });
});
