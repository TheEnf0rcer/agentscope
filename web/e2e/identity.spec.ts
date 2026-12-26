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

test.describe("Agent identity and permission intelligence", () => {
  test.beforeEach(async ({ context, page }) => {
    await context.clearCookies();
    await signInViaApi(page);
  });

  test("registers an agent and manages the credential lifecycle with one-time display and confirmation", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/agents");
    await expect(page.getByRole("heading", { name: "Agents", exact: true })).toBeVisible();
    await expect(page.getByText("Support Copilot").first()).toBeVisible();
    await expect(page.getByText("Sales Assistant").first()).toBeVisible();
    await expect(page.locator('tr[aria-label="Open agent Support Copilot"]')).toContainText("No credential");

    // Search and clear filters.
    await page.getByLabel("Search agents").fill("Sales");
    await expect(page.locator('tr[aria-label="Open agent Sales Assistant"]')).toBeVisible();
    await expect(page.locator('tr[aria-label="Open agent Support Copilot"]')).toHaveCount(0);
    await page.getByLabel("Clear agent search").click();
    await expect(page.locator('tr[aria-label="Open agent Support Copilot"]')).toBeVisible();

    // Register through the sheet.
    await page.getByRole("button", { name: "Register agent" }).first().click();
    const sheet = page.getByRole("dialog");
    await expect(sheet.getByRole("heading", { name: "Register agent" })).toBeVisible();
    await sheet.getByLabel("Display name").fill("E2E Identity Agent");
    await sheet.getByLabel("Description").fill("Agent created by the Playwright identity test.");
    await sheet.getByLabel("Owner").fill("QA Owner");
    await sheet.getByLabel("Tags").fill("e2e, identity");
    await sheet.getByRole("button", { name: "Register agent" }).click();
    await expect(sheet).toBeHidden();
    const notice = page.getByText("E2E Identity Agent is registered without a credential.");
    await expect(notice).toBeVisible();
    const row = page.locator('tr[aria-label="Open agent E2E Identity Agent"]');
    await expect(row).toBeVisible();
    await expect(row).toContainText("analyst");

    // Open the detail page.
    await row.getByRole("link").click();
    await expect(page).toHaveURL(/\/agents\/detail\/\?id=agt_/);
    await expect(page.getByRole("heading", { name: "E2E Identity Agent" })).toBeVisible();
    await expect(page.getByText("Agent created by the Playwright identity test.").first()).toBeVisible();
    await expect(page.getByText("No credential").first()).toBeVisible();

    // Issue a credential: shown once, never persisted in browser storage.
    await page.getByRole("tab", { name: "Credentials" }).click();
    await page.getByRole("button", { name: "Issue credential" }).click();
    const secretLocator = page.getByTestId("agent-credential-value");
    await expect(secretLocator).toBeVisible();
    const firstCredential = (await secretLocator.textContent())?.trim() ?? "";
    expect(firstCredential).toMatch(/^asa_[A-Za-z0-9_-]{20,}$/);
    await expect(page.getByText("Copy this credential now — it is shown once")).toBeVisible();
    const browserStorage = await page.evaluate(() => `${JSON.stringify(localStorage)} ${JSON.stringify(sessionStorage)}`);
    expect(browserStorage).not.toContain(firstCredential);
    expect(await page.locator("body").innerText()).not.toContain("credential_hash");

    // Reloading clears the one-time view; metadata stays.
    await page.reload();
    await page.getByRole("tab", { name: "Credentials" }).click();
    await expect(page.getByTestId("agent-credential-value")).toHaveCount(0);
    await expect(page.getByText("Credential configured").first()).toBeVisible();
    await expect(page.locator("body")).not.toContainText(firstCredential);
    const prefixOne = firstCredential.slice(0, 8);
    await expect(page.getByText(`${prefixOne}…`).first()).toBeVisible();

    // Rotate: old credential is replaced and a new secret is shown once.
    await page.getByRole("button", { name: "Rotate credential" }).click();
    await expect(secretLocator).toBeVisible();
    const rotatedCredential = (await secretLocator.textContent())?.trim() ?? "";
    expect(rotatedCredential).toMatch(/^asa_/);
    expect(rotatedCredential).not.toBe(firstCredential);
    await expect(page.getByText("Credential rotated. The previous credential no longer authenticates.")).toBeVisible();
    await page.reload();
    await page.getByRole("tab", { name: "Credentials" }).click();
    await expect(page.locator("body")).not.toContainText(rotatedCredential);

    // Revoke requires confirmation; Cancel keeps the credential.
    await page.getByRole("button", { name: "Revoke credential" }).click();
    const confirmDialog = page.getByRole("dialog");
    await expect(confirmDialog.getByRole("heading", { name: "Revoke credential?" })).toBeVisible();
    await confirmDialog.getByRole("button", { name: "Cancel" }).click();
    await expect(confirmDialog).toBeHidden();
    await expect(page.getByText("Credential configured").first()).toBeVisible();
    await page.getByRole("button", { name: "Revoke credential" }).click();
    await expect(page.getByRole("dialog").getByRole("heading", { name: "Revoke credential?" })).toBeVisible();
    await page.getByRole("dialog").getByRole("button", { name: "Confirm revoke" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(page.getByRole("button", { name: "Issue credential" })).toBeVisible();
    await expect(page.getByText("Credential revoked. Calls with the old credential now fail with HTTP 401.")).toBeVisible();
    const revokedBody = await page.locator("body").innerText();
    expect(revokedBody).not.toContain(firstCredential);
    expect(revokedBody).not.toContain(rotatedCredential);

    // Activity history records the lifecycle.
    await page.getByRole("tab", { name: "Activity" }).click();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.credential_created"]').first()).toBeVisible();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.credential_rotated"]').first()).toBeVisible();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.credential_revoked"]').first()).toBeVisible();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.registered"]').first()).toBeVisible();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.credential_rotated"]').first()).toContainText(E2E_OPERATOR);

    // Edit the role through the sheet.
    await page.getByRole("button", { name: "Edit agent" }).click();
    const editSheet = page.getByRole("dialog");
    await expect(editSheet.getByRole("heading", { name: "Edit agent" })).toBeVisible();
    await editSheet.getByLabel("Edit policy role").click();
    await page.getByRole("option", { name: "intern", exact: true }).click();
    await editSheet.getByRole("button", { name: "Save changes" }).click();
    await expect(editSheet).toBeHidden();
    await expect(page.getByText("Agent configuration saved. A new permission snapshot was recorded.")).toBeVisible();
    await page.getByRole("tab", { name: "Activity" }).click();
    await expect(page.locator('tr[aria-label="Agent activity entry agent.role_changed"]').first()).toContainText("analyst → intern");
    await expect(page.locator('tr[aria-label="Agent activity entry agent.role_changed"]').first()).toContainText(E2E_OPERATOR);

    // The matrix includes the new agent, has sticky headers, and cell tooltips carry policy explanations.
    await page.goto("/agents/matrix");
    await expect(page.getByRole("heading", { name: "Permission matrix" })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: /E2E Identity Agent/ })).toBeVisible();
    const cell = page.locator('[data-testid="permission-cell"][aria-label^="docs.read for E2E Identity Agent"]').first();
    await expect(cell).toBeVisible();
    const tooltip = (await cell.getAttribute("title")) ?? "";
    expect(tooltip).toContain("Rule:");
    expect(tooltip).toContain("Policy version:");
    expect(tooltip).toContain("Conditions:");
    expect(tooltip).toContain("role: intern");
    const sticky = await page.locator("table thead").first().evaluate((el) => getComputedStyle(el).position);
    expect(sticky).toBe("sticky");
    const firstHeaderSticky = await page.locator("table thead th").first().evaluate((el) => getComputedStyle(el).position);
    expect(firstHeaderSticky).toBe("sticky");
    await expect(page.locator('[data-testid="permission-cell"][aria-label^="email.send_email for E2E Identity Agent"]').first()).toHaveAttribute("data-state", "denied");

    // Drift history shows the latest snapshot for the role change with operator and policy version.
    await page.getByRole("tab", { name: "Drift history" }).click();
    await expect(page.getByText("Versioned permission drift")).toBeVisible();
    const firstSnapshot = page.locator('[aria-label^="Permission snapshot "]').first();
    await expect(firstSnapshot).toBeVisible();
    await expect(firstSnapshot).toContainText("Agent updated");
    await expect(firstSnapshot).toContainText(E2E_OPERATOR);
    await expect(firstSnapshot).toContainText("Policy");
    await expect(firstSnapshot).toContainText("Conditional changed");
    await expect(firstSnapshot.getByText(/change(s)? in this snapshot/)).toBeVisible();

    expect(errors).toEqual([]);
  });

  test("seeded agent shows findings and traffic filtered by agent, and audit filters cover identity events", async ({ page }) => {
    const errors = trackPageErrors(page);
    await page.goto("/agents");
    await page.locator('tr[aria-label="Open agent Support Copilot"]').getByRole("link").click();
    await expect(page.getByRole("heading", { name: "Support Copilot" })).toBeVisible();
    await expect(page.getByText("No credential").first()).toBeVisible();

    // Findings associated with the seeded support agent.
    await page.getByRole("tab", { name: "Findings" }).click();
    await expect(page.getByText("Untrusted email content reached an outbound tool").first()).toBeVisible();
    await page.getByRole("link", { name: "Open in Findings" }).click();
    await expect(page).toHaveURL(/\/findings\/\?agent=support-copilot/);
    await expect(page.getByText("Filtered to one agent")).toBeVisible();
    await expect(page.getByText("Untrusted email content reached an outbound tool").first()).toBeVisible();
    await page.getByRole("button", { name: "Clear agent filter" }).click();
    await expect(page.getByText("Filtered to one agent")).toHaveCount(0);

    // Traffic associated with the seeded support agent.
    await page.goto("/agents/detail?id=support-copilot");
    await page.getByRole("tab", { name: "Traffic" }).click();
    await expect(page.locator('tr[aria-label^="Open traffic "]').first()).toBeVisible();
    await page.getByRole("link", { name: "Open filtered traffic" }).click();
    await expect(page).toHaveURL(/\/traffic\/\?agent=support-copilot/);
    await expect(page.getByText("Filtered to one agent")).toBeVisible();
    await expect(page.locator('tr[aria-label^="Open traffic "]').first()).toBeVisible();

    // Audit log exposes new identity actions with trusted actor id and display name separated.
    await page.goto("/audit");
    await expect(page.getByRole("button", { name: "Role changes" })).toBeVisible();
    await page.getByRole("button", { name: "Credential issued" }).click();
    const issuedRow = page.locator('tr[aria-label^="Audit entry agent.credential_created"]').first();
    await expect(issuedRow).toBeVisible();
    await expect(issuedRow).toContainText(E2E_OPERATOR);
    // The audit row may show the short safe prefix, but never a full credential token.
    await expect(issuedRow).not.toContainText(/asa_[A-Za-z0-9_-]{16,}/);
    await page.getByRole("button", { name: "Permission snapshots" }).click();
    await expect(page.locator('tr[aria-label^="Audit entry permission.snapshot_created"]').first()).toBeVisible();

    expect(errors).toEqual([]);
  });
});
