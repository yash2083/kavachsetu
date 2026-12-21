import { expect, type Page, test } from "@playwright/test";
import { openWorkspace, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

const failures: string[] = [];
test.beforeEach(({ page }) => {
  page.on("pageerror", (error) => failures.push(String(error)));
  page.on("console", (message) => {
    // The browser logs every refused request; those are asserted on screen instead.
    if (message.type() === "error" && !message.text().includes("Failed to load resource")) failures.push(message.text());
  });
});
test.afterEach(() => expect(failures.splice(0)).toEqual([]));

const row = (page: Page, text: string) => page.getByRole("row").filter({ hasText: text });

test("sign-in refuses a wrong password without details", async ({ page }) => {
  await page.goto("/assets");
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill("wrong");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("username or password is incorrect");
});

test("an empty workspace says so instead of looking clean", async ({ page }) => {
  await signIn(page);
  await expect(page.getByText("LOCAL LAB", { exact: true })).toBeVisible();
  await expect(page.getByText("Nothing has been discovered yet")).toBeVisible();
  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await expect(page.getByText("No assets have been discovered")).toBeVisible();
});

test("preview, run and inspect a real lab scan", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Scope and controls" }).click();
  await page.getByRole("button", { name: "Start scan" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Profile").selectOption("LAB_ACTIVE_TEST");
  await expect(dialog.getByText("http://127.0.0.1:3000/")).toBeVisible();
  await expect(dialog.getByText("first 403 or 429 response")).toBeVisible();
  await dialog.getByRole("button", { name: "Start scan" }).dblclick();
  await expect(page).toHaveURL(/\/jobs\/\w{32}$/);
  await expect(page.locator(".facts").getByText("Completed")).toBeVisible({ timeout: 45_000 });
  await expect(page.getByText("no earlier complete scan")).toBeVisible();
  await page.getByRole("link", { name: "Discovery jobs" }).first().click();
  await expect(row(page, "Lab active test")).toHaveCount(1);

  // Overview totals must lead to lists with the same totals.
  await page.getByRole("link", { name: "Overview" }).click();
  const tiles = page.getByRole("navigation", { name: "Inventory counts" }).getByRole("link");
  await expect(tiles.first()).not.toContainText(/^0/);
  for (let i = 0; i < 5; i++) {
    const count = await tiles.nth(i).locator("strong").innerText();
    await tiles.nth(i).click();
    await expect(page.locator(".pager")).toContainText(count === "0" ? "0 records" : `of ${count}`);
    await page.goBack();
  }
});

test("follow an asset to its evidence and keep list state", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await page.getByLabel("Type", { exact: true }).selectOption("web_application");
  await expect(page.getByRole("button", { name: "Remove filter Type" })).toBeVisible();
  await page.getByRole("link", { name: "http://127.0.0.1:3000" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("http://127.0.0.1:3000");
  await expect(page.getByText("OWASP Juice Shop")).toBeVisible();
  await page.getByRole("link", { name: /^Observations/ }).click();
  const opener = page.getByRole("link", { name: "View", exact: true }).first();
  await opener.click();
  const drawer = page.getByRole("dialog", { name: "Evidence record" });
  await expect(drawer.getByText("Hash matches")).toBeVisible();
  await expect(drawer.locator("pre")).toContainText("Status: 200");
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/tab=history$/);
  await page.getByRole("navigation", { name: "Breadcrumb" }).waitFor();
  while (!page.url().includes("asset_type")) await page.goBack();
  await expect(page.getByRole("button", { name: "Remove filter Type" })).toBeVisible();
});

test("filter, sort, search and export endpoints", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Endpoints and APIs" }).click();
  await page.getByLabel("Basis").selectOption("documented");
  await expect(row(page, "/b2b/v2/orders")).toContainText("POST");
  await expect(page.locator(".pager")).toContainText("of 1");
  await page.reload();
  await expect(page.locator(".pager")).toContainText("of 1");
  await page.getByRole("button", { name: "Clear all" }).click();
  await page.getByLabel("Search path").fill("no-such-path");
  await expect(page.getByText("No records match the active filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear all" }).click();
  await page.getByRole("button", { name: "Path" }).click();
  await expect(page.getByRole("columnheader", { name: "Path" })).toHaveAttribute("aria-sort", "descending");
  const saved = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  expect((await saved).suggestedFilename()).toMatch(/^kavachsetu-local_lab-endpoints-.*\.csv$/);

  await page.getByPlaceholder("Search stored records").fill("express");
  await page.locator(".search-results").getByRole("link", { name: /Express/ }).click();
  await expect(row(page, "Express")).toContainText("range");
});

test("review an asset and find the decision in the audit trail", async ({ page }) => {
  await signIn(page);
  await page.goto("/assets?asset_type=web_application");
  await page.getByRole("link", { name: "http://127.0.0.1:3000" }).click();
  await page.getByRole("button", { name: "Review asset" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Change").selectOption("environment");
  await dialog.getByLabel("New value").selectOption("Testing");
  await dialog.getByLabel("Reason").fill("This is our practice target");
  await dialog.getByRole("button", { name: "Save review" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Set by analyst")).toBeVisible();
  await page.getByRole("link", { name: /^Notes/ }).click();
  await page.getByLabel("Note", { exact: true }).fill("Contact the lab owner. password=supersecret1");
  await page.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByText("Contact the lab owner. password=[redacted]")).toBeVisible();
  await page.getByRole("link", { name: "Audit trail" }).click();
  await expect(row(page, "environment Unknown -> Testing")).toContainText("This is our practice target");
});

test("a second scan reports no false changes", async ({ page }) => {
  await signIn(page);
  await page.goto("/scopes");
  await page.getByRole("button", { name: "Start scan" }).click();
  await page.getByRole("dialog").getByLabel("Profile").selectOption("LAB_ACTIVE_TEST");
  await page.getByRole("dialog").getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByText("No difference from the previous complete scan")).toBeVisible({ timeout: 45_000 });
});

test("emergency stop blocks scanning until an administrator releases it", async ({ page, browser }) => {
  const analyst = await (await browser.newContext()).newPage();
  await signIn(analyst, "analyst");
  await analyst.getByRole("button", { name: "Emergency stop" }).click();
  await analyst.getByLabel("Reason").fill("Drill");
  await analyst.getByRole("button", { name: "Stop everything" }).click();
  await expect(analyst.getByText("EMERGENCY STOP ENGAGED")).toBeVisible();
  await expect(analyst.getByRole("button", { name: "Release" })).toHaveCount(0);
  await analyst.close();

  await signIn(page);
  await page.goto("/scopes");
  await expect(page.getByRole("button", { name: "Start scan" })).toBeDisabled();
  await expect(page.getByText("Scans are blocked")).toBeVisible();
  await page.getByRole("button", { name: "Release" }).click();
  await page.getByLabel("Reason").fill("Drill finished");
  await page.getByRole("button", { name: "Release stop" }).click();
  await expect(page.getByRole("button", { name: "Start scan" })).toBeEnabled();
});

test("scope creation refuses a bank address and accepts a lab one", async ({ page }) => {
  await signIn(page);
  await page.goto("/scopes");
  await page.getByRole("button", { name: "New lab scope" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Spare lab");
  await dialog.getByLabel("Host", { exact: true }).fill("au.bank.in");
  await dialog.getByLabel("Approved by").fill("Lab owner");
  await dialog.getByLabel("Approval reference").fill("LAB-9");
  await dialog.getByLabel("Your password").fill("e2e-only-password");
  await dialog.getByRole("button", { name: "Create scope" }).click();
  await expect(dialog.getByRole("alert")).toContainText("lab hosts must be");
  await dialog.getByLabel("Host", { exact: true }).fill("127.0.0.1");
  await dialog.getByLabel("Port").fill("3999");
  await dialog.getByRole("button", { name: "Create scope" }).click();
  await expect(page.getByRole("heading", { name: "Spare lab" })).toBeVisible();
});

test("public seed import is labelled and cannot be scanned", async ({ page }) => {
  await signIn(page);
  await openWorkspace(page, "AU Public Seed");
  await expect(page.getByText("PASSIVE INTELLIGENCE · NOT LIVE VERIFIED")).toBeVisible();
  await page.getByRole("link", { name: "Import", exact: true }).click();
  await page.getByLabel("JSON file").setInputFiles("../data/seed-imports/au-public-seed.json");
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText("4 imported, 0 rejected. No traffic was sent.")).toBeVisible();
  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await expect(page.getByText("Not contacted")).toHaveCount(4);
  await page.getByRole("link", { name: "Scope and controls" }).click();
  await expect(page.getByText("needs written approval")).toBeVisible();
  await expect(page.getByRole("button", { name: /scan|lab scope/i })).toHaveCount(0);
});

test("a read-only executive sees no controls", async ({ page }) => {
  await signIn(page, "exec");
  for (const name of ["Import", "Audit trail"]) await expect(page.getByRole("link", { name, exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Emergency stop" })).toHaveCount(0);
  await page.goto("/endpoints");
  await expect(page.getByRole("button", { name: "Export CSV" })).toHaveCount(0);
  await page.getByRole("link", { name: "View", exact: true }).first().click();
  await expect(page.getByText("cannot open its content")).toBeVisible();
  await page.goto("/audit");
  await expect(page.getByRole("alert")).toContainText("does not include the audit.read permission");
});

test("an API outage is shown, not hidden", async ({ page }) => {
  await signIn(page);
  await page.route("**/overview", (route) => route.abort());
  await page.getByRole("link", { name: "Technologies" }).click();
  await page.waitForTimeout(5_200);
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(page.getByText("Showing the last loaded data")).toBeVisible({ timeout: 15_000 });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("not responding", { timeout: 15_000 });
});

test("a server-side sign-out returns to the sign-in screen", async ({ page }) => {
  await signIn(page);
  await page.context().clearCookies();
  await page.getByRole("link", { name: "Evidence" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});
