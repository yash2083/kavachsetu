import { expect, type Page, test } from "@playwright/test";
import { openWorkspace, signIn } from "./helpers";

function attachDiagnostics(page: Page, label: string) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedRequests: string[] = [];
  const badResponses: string[] = [];

  page.on("console", (msg) => {
    if (msg.type() === "error" || msg.type() === "warning") {
      consoleErrors.push(`[${msg.type()}] ${msg.text()}`);
    }
  });
  page.on("pageerror", (err) => pageErrors.push(String(err)));
  page.on("requestfailed", (req) => failedRequests.push(`${req.method()} ${req.url()} -> ${req.failure()?.errorText}`));
  page.on("response", (res) => {
    if (res.status() >= 400) badResponses.push(`${res.status()} ${res.request().method()} ${res.url()}`);
  });

  return () => {
    console.log(
      `[diag:${label}] console=${JSON.stringify(consoleErrors)} pageErrors=${JSON.stringify(pageErrors)} ` +
        `failedRequests=${JSON.stringify(failedRequests)} badResponses=${JSON.stringify(badResponses)}`,
    );
  };
}

test.describe("Agent Activity dashboard (/agents)", () => {
  test("displays privacy policy, launches multi-agent run, inspects traces, tool calls, evidence links and approval states", async ({ page }) => {
    const dump = attachDiagnostics(page, "agents-flow");
    try {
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

      await expect(page.getByText("12 / 16 steps")).toBeVisible({ timeout: 25_000 });
      const stepsTable = page.getByRole("region", { name: "Agent steps table" });
      await expect(stepsTable.getByRole("cell", { name: "Planner", exact: true })).toBeVisible();
      await expect(stepsTable.getByRole("cell", { name: "Scout", exact: true })).toBeVisible();
      await expect(stepsTable.getByRole("cell", { name: "Skeptic", exact: true })).toBeVisible();
      await expect(stepsTable.getByRole("cell", { name: "Path analyst", exact: true })).toBeVisible();
      await expect(stepsTable.getByRole("cell", { name: "Reporter", exact: true })).toBeVisible();

      // Guarded tool calls table & evidence drawer link
      await expect(page.getByRole("heading", { name: /Guarded tool calls/ })).toBeVisible();
      await expect(page.getByText("Controlled validation status")).toBeVisible();
      const evLink = page.locator("a[href*='?evidence=']").first();
      if ((await evLink.count()) > 0) {
        await evLink.click();
        await expect(page.getByRole("dialog")).toBeVisible();
        await page.keyboard.press("Escape");
      }

      // Verify AUTHORISED_ASSESSMENT without P3-J approval is rejected on PUBLIC_SEED workspace (API check)
      const seedId = await page.evaluate(async () => {
        const res = await fetch("/api/v1/organisations");
        const orgs = (await res.json()) as { id: string; data_mode: string }[];
        return orgs.find((o) => o.data_mode === "PUBLIC_SEED")?.id ?? "";
      });
      const csrf = await page.evaluate(async () => {
        const res = await fetch("/api/v1/auth/session");
        return ((await res.json()) as { csrf_token: string }).csrf_token;
      });
      const deniedStatus = await page.evaluate(
        async ({ id, token }) => {
          const r = await fetch(`/api/v1/organisations/${id}/agents/runs`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": token },
            body: JSON.stringify({ mode: "AUTHORISED_ASSESSMENT" }),
          });
          return r.status;
        },
        { id: seedId, token: csrf },
      );
      expect(deniedStatus).toBe(403);
    } finally {
      dump();
    }
  });

  test("enforces read-only RBAC for executive_reader and handles emergency stop banner", async ({ page }) => {
    const dump = attachDiagnostics(page, "agents-rbac-stop");
    try {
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
      await expect(page.getByText(/EMERGENCY_STOP/)).toBeVisible({ timeout: 20_000 });

      // Release emergency stop so state stays clean
      await page.getByRole("button", { name: "Release" }).click();
      await page.getByLabel("Reason").fill("E2E cleanup");
      await page.getByRole("button", { name: "Release stop" }).click();
      await expect(page.getByText("EMERGENCY STOP ENGAGED")).toHaveCount(0);
    } finally {
      dump();
    }
  });
});
