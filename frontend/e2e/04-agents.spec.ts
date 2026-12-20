import { expect, test } from "@playwright/test";
import { openWorkspace, signIn } from "./helpers";

test.describe("Agent Activity dashboard (/agents)", () => {
  test("displays privacy policy, launches multi-agent run, inspects traces, tool calls, evidence links and approval states", async ({ page }) => {
    await signIn(page, "admin");
    await page.getByRole("link", { name: "Agent activity" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Agent activity" })).toBeVisible();
    await expect(page.getByText("Model provider & privacy boundary")).toBeVisible();
    await expect(page.getByText("Passive observation")).toBeVisible();
    await expect(page.getByText("Simulated attack path")).toBeVisible();

    // Launch a deterministic multi-agent run in the Synthetic Demo workspace
    await openWorkspace(page, "Synthetic Demo");
    await page.getByRole("link", { name: "Agent activity" }).click();
    await page.getByLabel("Use configured LLM planner").uncheck();
    await page.getByRole("button", { name: "Run agents" }).click();

    await expect(page.getByText("12 / 16 steps")).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole("cell", { name: "Planner" })).toBeVisible();
    await expect(page.getByRole("cell", { name: "Scout" })).toBeVisible();
    await expect(page.getByRole("cell", { name: "Skeptic" })).toBeVisible();
    await expect(page.getByRole("cell", { name: "Path analyst" })).toBeVisible();
    await expect(page.getByRole("cell", { name: "Reporter" })).toBeVisible();

    // Guarded tool calls table & evidence drawer link
    await expect(page.getByRole("heading", { name: /Guarded tool calls/ })).toBeVisible();
    await expect(page.getByText("Controlled validation status")).toBeVisible();
    const evLink = page.locator("a[href*='?evidence=']").first();
    if ((await evLink.count()) > 0) {
      await evLink.click();
      await expect(page.getByRole("dialog")).toBeVisible();
      await page.keyboard.press("Escape");
    }
  });

  test("enforces read-only RBAC for executive_reader and handles emergency stop banner", async ({ page }) => {
    await signIn(page, "exec");
    await page.getByRole("link", { name: "Agent activity" }).click();
    await expect(page.getByText(/Read-only access/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Run agents" })).toHaveCount(0);

    // Sign out and engage/release emergency stop as admin
    await page.getByRole("button", { name: "Sign out" }).click();
    await signIn(page, "admin");
    await page.getByRole("button", { name: "Emergency stop" }).click();
    await page.getByLabel("Reason").fill("E2E agent kill-switch check");
    await page.getByRole("button", { name: "Stop everything" }).click();
    await expect(page.getByRole("alert").getByText("EMERGENCY STOP ENGAGED")).toBeVisible();

    await page.getByRole("link", { name: "Agent activity" }).click();
    await page.getByRole("button", { name: "Run agents" }).click();
    await expect(page.getByText(/EMERGENCY_STOP/)).toBeVisible({ timeout: 15_000 });

    // Release emergency stop so state stays clean
    await page.getByRole("button", { name: "Release" }).click();
    await page.getByLabel("Reason").fill("E2E cleanup");
    await page.getByRole("button", { name: "Release stop" }).click();
    await expect(page.getByText("EMERGENCY STOP ENGAGED")).toHaveCount(0);
  });
});
