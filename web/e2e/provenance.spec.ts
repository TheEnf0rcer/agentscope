import { expect, test, type Page } from "@playwright/test";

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
    if (/favicon|Failed to load resource/i.test(text)) return;
    errors.push(`console: ${text}`);
  });
  return errors;
}

interface GraphNode {
  id: string;
  node_type: string;
  trace_id: string;
  sensitivity: string;
  trust: string;
  confidence: string;
  metadata?: Record<string, unknown> | null;
}

interface GraphResponse {
  nodes: GraphNode[];
  page: { total_nodes: number };
  analyses: Array<{ trace_id: string; status: string }>;
}

async function fetchGraph(page: Page, query: string): Promise<GraphResponse> {
  const response = await page.request.get(`/api/v1/provenance/graph?${query}`);
  expect(response.status()).toBe(200);
  return (await response.json()) as GraphResponse;
}

async function pickFindingTrace(page: Page): Promise<string> {
  const graph = await fetchGraph(page, "limit=1000");
  const outbound = graph.nodes.filter((n) => n.node_type === "finding" && String(n.metadata?.title ?? "").startsWith("Sensitive outbound action"));
  expect(outbound.length, "seeded provenance graph should contain a sensitive outbound finding").toBeGreaterThan(0);
  const withReport = outbound.find((f) =>
    graph.nodes.some((n) => n.trace_id === f.trace_id && n.node_type === "external_content" && n.metadata?.origin === "agent_reported"),
  );
  return (withReport ?? outbound[0]).trace_id;
}

test.describe("Data flow intelligence and provenance tracking", () => {
  test.beforeEach(async ({ context, page }) => {
    await context.clearCookies();
    await signInViaApi(page);
  });

  test("renders the data flow graph, opens the evidence inspector, and navigates between related views", async ({ page }) => {
    const errors = trackPageErrors(page);
    const trace = await pickFindingTrace(page);

    await page.goto("/provenance");
    await expect(page.getByRole("heading", { name: "Data Flow", exact: true })).toBeVisible();
    await expect(page.getByTestId("data-flow-canvas")).toBeVisible();
    await expect(page.getByTestId("provenance-legend")).toBeVisible();
    await expect(page.locator(".react-flow__minimap")).toBeVisible();
    await expect(page.locator(".react-flow__controls")).toBeVisible();
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();
    await expect(page.locator('[data-node-type="tool"]').first()).toBeVisible();
    await expect(page.locator('[data-node-type="finding"]').first()).toBeVisible();
    await expect(page.getByTestId("provenance-legend")).toContainText("Directly observed");
    await expect(page.getByTestId("provenance-legend")).toContainText("Correlated");
    await expect(page.getByTestId("provenance-legend")).toContainText("temporal proximity alone is not treated as transfer");

    // Expand and collapse a node inline.
    const firstExpand = page.locator('[data-testid^="prov-node-"] button[aria-label^="Expand "]').first();
    await firstExpand.click();
    await expect(page.getByText("Sanitised metadata only").first()).toBeVisible();
    await page.getByRole("button", { name: "Collapse all nodes" }).click();
    await expect(page.getByText("Sanitised metadata only")).toHaveCount(0);

    // Filter by trace and inspect the graph for that trace.
    const responsePromise = page.waitForResponse((response) => response.url().includes(`/api/v1/provenance/graph?`) && response.url().includes(`trace_id=${trace}`));
    const traceGraph = await fetchGraph(page, `trace_id=${encodeURIComponent(trace)}&limit=400`);
    await page.goto(`/provenance?trace_id=${encodeURIComponent(trace)}`);
    expect((await responsePromise).status()).toBe(200);
    await expect(page.getByTestId("analysis-status").first()).toBeVisible();
    await expect(page.locator('[data-testid^="prov-node-"]')).toHaveCount(traceGraph.nodes.length);
    await expect(page.getByTestId("evidence-inspector")).toContainText("No node selected");

    // Select the finding node.
    const findingNode = page.locator('[data-node-type="finding"]').filter({ hasText: "Sensitive outbound action" }).first();
    await findingNode.click();
    await expect(findingNode).toHaveAttribute("data-selected", "true");
    const inspector = page.getByTestId("evidence-inspector");
    await expect(inspector.getByTestId("inspector-title")).toContainText("Sensitive outbound action");
    await expect(page.getByRole("tab", { name: "Overview" })).toBeVisible();
    await expect(inspector).toContainText("Analysis:");
    await expect(inspector.getByRole("link", { name: /Data flow graph/ })).toHaveAttribute("href", new RegExp(`/provenance/?\\?trace_id=`));
    await expect(inspector.getByRole("link", { name: /Execution graph/ }).first()).toBeVisible();
    await expect(inspector.getByRole("link", { name: /Traffic inspector/ })).toBeVisible();
    await expect(inspector.getByRole("link", { name: /Agent details/ })).toBeVisible();
    await expect(inspector.getByRole("link", { name: /Permission matrix/ })).toBeVisible();
    await expect(inspector.getByRole("link", { name: /Findings/ }).first()).toBeVisible();
    await expect(inspector.getByRole("link", { name: /Audit records/ })).toBeVisible();

    // Classification tab: finding nodes have no classification record, so it stays unknown.
    await page.getByRole("tab", { name: "Classification" }).click();
    await expect(inspector).toContainText("No classification record");
    await expect(inspector).toContainText("Caller-supplied classification labels are never trusted");

    // Relationships tab: explanations and neighbour navigation.
    await page.getByRole("tab", { name: "Relationships" }).click();
    await expect(inspector.getByTestId("relationship-row").first()).toBeVisible();
    await expect(inspector.getByTestId("relationship-row").first()).toContainText("generated finding");
    await expect(inspector.getByTestId("relationship-row").first()).toContainText("Generated by deterministic defensive provenance analysis");

    // Related findings tab and the finding link preserves the trace reference.
    await page.getByRole("tab", { name: "Related findings" }).click();
    await expect(inspector.getByTestId("inspector-finding").first()).toBeVisible();
    await expect(inspector.getByTestId("inspector-finding").first()).toContainText("Sensitive outbound action");
    await expect(inspector.getByTestId("inspector-finding").first()).toContainText("Expected policy behaviour");
    await expect(inspector.getByTestId("inspector-finding").first()).toContainText("Recommended remediation");

    // Select a tool node via API-known id and inspect classification, trust, policy, traffic and timeline.
    const toolNode = page.locator('[data-node-type="tool"]').first();
    await toolNode.click();
    await expect(inspector.getByTestId("inspector-title")).toContainText("email.send_email");
    await page.getByRole("tab", { name: "Classification" }).click();
    await expect(inspector.getByTestId("classification-sensitivity")).toContainText("Confidential");
    await expect(inspector.getByTestId("classification-sensitivity")).toContainText("Rule identifier");
    await expect(inspector.getByTestId("classification-sensitivity")).toContainText("Rule version");
    await expect(inspector.getByTestId("classification-sensitivity")).toContainText("Evidence source");
    await page.getByRole("tab", { name: "Trust" }).click();
    await expect(inspector).toContainText("Unknown trust");
    await expect(inspector).toContainText("High — direct proxy");
    await page.getByRole("tab", { name: "Policy decisions" }).click();
    await expect(inspector.getByTestId("decision-row").first()).toBeVisible();
    await expect(inspector.getByTestId("decision-row").first()).toContainText("email.send_email");
    await page.getByRole("tab", { name: "Traffic" }).click();
    await expect(inspector.getByTestId("inspector-traffic").first()).toBeVisible();
    await expect(inspector).toContainText("Sanitised evidence only");
    await expect(inspector.getByRole("link", { name: /Open traffic inspector/ })).toHaveAttribute("href", /\/traffic\/?\?traffic=/);
    await page.getByRole("tab", { name: "Timeline" }).click();
    await expect(inspector).toContainText("Proxy observed");

    // Navigate to the execution graph and back, then to findings filtered by the trace.
    await page.getByRole("tab", { name: "Overview" }).click();
    await inspector.getByRole("link", { name: /Execution graph/ }).first().click();
    await expect(page).toHaveURL(new RegExp(`/graph/?\\?trace=${trace}`));
    await expect(page.getByRole("heading", { name: "Execution graph", exact: true })).toBeVisible();
    await page.goBack();
    await expect(page.getByTestId("evidence-inspector")).toBeVisible();

    // Agent-reported content node shows the unverified origin badge in its timeline.
    const reported = page.locator('[data-node-type="external_content"]').first();
    await reported.click();
    await expect(inspector).toContainText("Unverified agent claim");
    await page.getByRole("tab", { name: "Timeline" }).click();
    await expect(inspector).toContainText("Agent reported · unverified");

    // Go to findings filtered by this trace from the inspector related views.
    await page.getByRole("tab", { name: "Overview" }).click();
    await inspector.getByRole("link", { name: /^Findings$/ }).click();
    await expect(page).toHaveURL(new RegExp(`/findings/?\\?trace_id=${trace}`));
    await expect(page.getByText("Filtered to one trace")).toBeVisible();
    const traceFindings = await page.request.get(`/api/v1/findings?trace_id=${encodeURIComponent(trace)}&limit=200`);
    const traceFindingsBody = (await traceFindings.json()) as { total: number };
    expect(traceFindingsBody.total).toBeGreaterThan(0);
    await page.getByRole("link", { name: "Open data flow" }).click();
    await expect(page).toHaveURL(new RegExp(`/provenance/?\\?trace_id=${trace}`));
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    // Close the inspector.
    await page.locator('[data-node-type="tool"]').first().click();
    await page.getByRole("button", { name: "Close evidence inspector" }).click();
    await expect(page.getByTestId("evidence-inspector")).toContainText("No node selected");

    expect(errors).toEqual([]);
  });

  test("filters by search, classification, trust, confidence, findings and time range, and highlights findings", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/provenance");
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    // Search filter.
    const searchResponse = page.waitForResponse((response) => response.url().includes("/api/v1/provenance/graph?") && response.url().includes("q=email.send_email"));
    await page.getByLabel("Search").fill("email.send_email");
    await page.getByRole("button", { name: "Apply filters" }).click();
    expect((await searchResponse).status()).toBe(200);
    await expect(page.locator('[data-node-type="tool"]').first()).toContainText("email.send_email");

    // No-results state and reset.
    await page.getByLabel("Search").fill("no-such-provenance-entry-xyz");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await expect(page.getByText("No data flow nodes match these filters")).toBeVisible();
    await page.getByLabel("Reset filters").click();
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    // Classification, trust and confidence filters.
    await page.getByRole("combobox", { name: "Sensitivity" }).click();
    await page.getByRole("option", { name: "Confidential" }).click();
    await page.getByRole("combobox", { name: "Trust" }).click();
    await page.getByRole("option", { name: "Unknown trust" }).click();
    await page.getByRole("combobox", { name: "Confidence" }).click();
    await page.getByRole("option", { name: "High confidence" }).click();
    const filterResponse = page.waitForResponse(
      (response) =>
        response.url().includes("sensitivity=confidential") &&
        response.url().includes("trust=unknown") &&
        response.url().includes("confidence=high"),
    );
    await page.getByRole("button", { name: "Apply filters" }).click();
    expect((await filterResponse).status()).toBe(200);
    const expected = await fetchGraph(page, "sensitivity=confidential&trust=unknown&confidence=high&limit=400");
    await expect(page.getByText(new RegExp(`^${expected.page.total_nodes} nodes`))).toBeVisible();
    for (const node of expected.nodes) {
      const card = page.getByTestId(`prov-node-${node.id}`);
      await expect(card).toContainText("Confidential");
      await expect(card).toContainText("? trust");
      await expect(card).toContainText("High conf.");
    }
    await page.getByLabel("Reset filters").click();
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    // Findings-only filter and highlighting.
    await page.getByLabel("Findings only").check();
    const findingsResponse = page.waitForResponse((response) => response.url().includes("findings_only=true"));
    await page.getByRole("button", { name: "Apply filters" }).click();
    expect((await findingsResponse).status()).toBe(200);
    const findingsOnly = await fetchGraph(page, "findings_only=true&limit=400");
    await expect(page.locator('[data-testid^="prov-node-"]')).toHaveCount(findingsOnly.nodes.length);
    await expect(page.locator('[data-node-type="finding"][data-highlighted="true"]').first()).toBeVisible();
    await page.getByLabel("Highlight findings").uncheck();
    await expect(page.locator('[data-node-type="finding"][data-highlighted="true"]')).toHaveCount(0);
    await page.getByLabel("Highlight findings").check();
    await expect(page.locator('[data-node-type="finding"][data-highlighted="true"]').first()).toBeVisible();
    await page.getByLabel("Reset filters").click();
    await expect(page.locator('[data-node-type="tool"]').first()).toBeVisible();

    // Time range filter sends a since parameter and keeps recent seeded data visible.
    await page.getByRole("combobox", { name: "Time range" }).click();
    await page.getByRole("option", { name: "Last 24 hours" }).click();
    const timeResponse = page.waitForResponse((response) => response.url().includes("/api/v1/provenance/graph?") && response.url().includes("since="));
    await page.getByRole("button", { name: "Apply filters" }).click();
    expect((await timeResponse).status()).toBe(200);
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    // Agent and session filters narrow the graph.
    await page.getByLabel("Reset filters").click();
    await page.getByRole("textbox", { name: "Agent", exact: true }).fill("support-copilot");
    const agentResponse = page.waitForResponse((response) => response.url().includes("agent_id=support-copilot"));
    await page.getByRole("button", { name: "Apply filters" }).click();
    expect((await agentResponse).status()).toBe(200);
    const agentGraph = await fetchGraph(page, "agent_id=support-copilot&limit=400");
    await expect(page.getByText(new RegExp(`^${agentGraph.page.total_nodes} nodes`))).toBeVisible();

    expect(errors).toEqual([]);
  });

  test("dashboard provenance metrics show unknown coverage, audit marks legacy actors, and findings show trace references", async ({ page }) => {
    const errors = trackPageErrors(page);
    const trace = await pickFindingTrace(page);

    // Intercept the dashboard response so missing coverage (null) must render as Unknown, not 0%.
    await page.route("**/api/v1/dashboard", async (route) => {
      const response = await route.fetch();
      const data = (await response.json()) as { metrics?: { provenance?: Record<string, unknown> } };
      if (data.metrics?.provenance) {
        data.metrics.provenance.classification_coverage = null;
        data.metrics.provenance.provenance_coverage = null;
        data.metrics.provenance.classified_operations = 0;
        data.metrics.provenance.unclassified_operations = 0;
      }
      await route.fulfill({ response, json: data });
    });
    await page.goto("/");
    const metrics = page.getByTestId("provenance-metrics");
    await expect(metrics).toBeVisible();
    await expect(page.getByRole("heading", { name: "Data flow provenance" })).toBeVisible();
    for (const label of [
      "Classified operations",
      "Unclassified operations",
      "Sensitive observations",
      "Untrusted observations",
      "Blocked sensitive operations",
      "Pending sensitive operations",
      "Approved sensitive operations",
      "Completed sensitive operations",
      "Incomplete traces",
      "Classification coverage",
      "Provenance coverage",
    ]) {
      await expect(metrics).toContainText(label);
    }
    await expect(metrics).toContainText("Unknown — no observed operations yet");
    await expect(metrics).toContainText("Unknown — no traces observed yet");
    await page.unroute("**/api/v1/dashboard");

    // Audit rows backfilled as legacy unverified identities carry an explicit badge.
    await page.route("**/api/v1/audit?*", async (route) => {
      const response = await route.fetch();
      const data = (await response.json()) as { items: Array<Record<string, unknown>> };
      if (data.items.length > 0) {
        data.items[0].actor_verified = false;
        data.items[0].actor_source = "legacy_unverified";
        data.items[0].actor_name = "Legacy Operator";
        data.items[0].actor = "Legacy Operator";
      }
      if (data.items.length > 1) {
        data.items[1].actor_verified = false;
        data.items[1].actor_source = "unauthenticated";
        data.items[1].actor_name = "New Unverified Operator";
        data.items[1].actor = "New Unverified Operator";
      }
      await route.fulfill({ response, json: data });
    });
    await page.goto("/audit");
    const auditRows = page.locator('tr[aria-label^="Audit entry"]');
    await expect(page.getByText("Legacy (unverified)").first()).toBeVisible();
    await expect(auditRows.first()).toContainText("Legacy Operator");
    await expect(auditRows.first()).toContainText("Legacy (unverified)");
    await expect(auditRows.nth(1)).toContainText("New Unverified Operator");
    await expect(auditRows.nth(1)).toContainText("Unverified actor");
    await expect(auditRows.nth(1)).not.toContainText("Legacy (unverified)");
    await page.unroute("**/api/v1/audit?*");

    // Findings linked to a trace show the trace reference and open the trace-filtered data flow.
    await page.goto(`/findings?trace_id=${encodeURIComponent(trace)}`);
    await expect(page.getByText("Filtered to one trace")).toBeVisible();
    const findingRow = page.locator('tr[aria-label^="Open finding"]').first();
    await expect(findingRow).toBeVisible();
    await findingRow.click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText("Trace reference");
    await expect(dialog).toContainText(trace);
    await dialog.getByRole("link", { name: "Open data flow" }).click();
    await expect(page).toHaveURL(new RegExp(`/provenance/?\\?trace_id=${trace}`));
    await expect(page.locator('[data-testid^="prov-node-"]').first()).toBeVisible();

    expect(errors).toEqual([]);
  });
});
