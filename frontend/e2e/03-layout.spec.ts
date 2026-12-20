import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import { openWorkspace, signIn } from "./helpers";

const VIEWPORTS = [
  ["1440", 1440, 900],
  ["1280", 1280, 800],
  ["1024", 1024, 768],
  ["768", 768, 1024],
  ["390", 390, 844],
  ["360", 360, 800],
  // Browser zoom shrinks the CSS viewport: 1440x900 at 125% and 150%.
  ["zoom125", 1152, 720],
  ["zoom150", 960, 600],
] as const;
const ROUTES = ["/", "/assets", "/domains", "/web-apps", "/infrastructure", "/endpoints", "/technologies", "/jobs", "/evidence", "/import", "/scopes", "/approvals", "/audit", "/health", "/missing"];

const INTELLIGENCE = ["/findings", "/third-parties", "/threats", "/services", "/graph", "/choke-points", "/remediations", "/monitoring", "/reports", "/reports/executive", "/feeds"];

/** Finds page overflow, text outside its box, and controls covered by something else. */
async function layoutProblems(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const problems: string[] = [];
    const name = (el: Element) => `${el.tagName.toLowerCase()}.${el.className} "${(el.textContent ?? "").trim().slice(0, 40)}"`;
    const root = document.documentElement;
    if (root.scrollWidth > root.clientWidth) problems.push(`page overflows by ${root.scrollWidth - root.clientWidth}px`);
    const main = document.querySelector(".main")!;
    if (main.scrollWidth > main.clientWidth) problems.push(`main overflows by ${main.scrollWidth - main.clientWidth}px`);
    for (const el of document.querySelectorAll("h1, h2, .btn, .tag, .status, .notice, .facts > div, .metrics a, .chip, th, .bar-name, .mode > *")) {
      if (el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0 && getComputedStyle(el).display !== "inline") problems.push(`clipped: ${name(el)}`);
    }
    // An open dialog or menu covers the page on purpose, so only its own controls count.
    for (const el of document.querySelectorAll("td a.mono")) {
      const short = (el.textContent ?? "").length <= 24;
      if (short && el.getClientRects().length > 1) problems.push(`split across lines: ${name(el)}`);
    }
    for (const el of document.querySelectorAll("dialog .body")) {
      if (Number.parseFloat(getComputedStyle(el).paddingLeft) < 12) problems.push("dialog body has no padding");
    }
    const scope = document.querySelector("dialog[open]") ?? document.querySelector(".nav[data-open='true']") ?? document;
    for (const el of scope.querySelectorAll("a, button, input, select, textarea")) {
      if (el.matches(".skip, .nav-backdrop") || el.closest(".nav:not([data-open='true'])") && innerWidth < 1024) continue;
      const box = el.getClientRects()[0];
      if (!box || box.width === 0) continue;
      const x = box.left + Math.min(box.width / 2, 20);
      const y = box.top + box.height / 2;
      if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) continue;
      const clip = el.closest(".table-wrap, .main, .tabs, .nav, dialog .body")?.getBoundingClientRect();
      if (clip && (x > clip.right || x < clip.left || y < clip.top || y > clip.bottom)) continue;
      const top = document.elementFromPoint(x, y);
      if (top && top !== el && !el.contains(top) && !top.contains(el)) problems.push(`covered: ${name(el)} by ${name(top)}`);
    }
    return problems;
  });
}

async function settle(page: Page) {
  await expect(page.locator(".skeleton")).toHaveCount(0);
}

async function accessible(page: Page) {
  const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
  return violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target).join(" | ")}`);
}

for (const [name, width, height] of VIEWPORTS) {
  test(`every screen fits at ${name}`, async ({ page }) => {
    test.setTimeout(300_000);
    await page.setViewportSize({ width, height });
    await signIn(page);
    await expect(page.getByRole("button", { name: "Menu", exact: true })).toBeVisible({ visible: width < 1024 });
    const asset = await page.request.get("/api/v1/organisations").then(async (reply) => {
      const lab = (await reply.json())[0].id;
      const assets = await (await page.request.get(`/api/v1/organisations/${lab}/assets?asset_type=web_application`)).json();
      const jobs = await (await page.request.get(`/api/v1/organisations/${lab}/scans`)).json();
      return { asset: assets.items[0].id as string, job: jobs.items[0].id as string };
    });
    const detail = `/assets/${asset.asset}`;
    const routes = [...ROUTES, detail, `${detail}?tab=endpoints`, `${detail}?tab=technologies`, `${detail}?tab=relationships`, `${detail}?tab=history`, `${detail}?tab=notes`, `/jobs/${asset.job}`];
    for (const route of routes) {
      await page.goto(route);
      await settle(page);
      expect.soft(await layoutProblems(page), `${route} at ${name}`).toEqual([]);
      if (["1440", "390"].includes(name)) {
        expect.soft(await accessible(page), `axe ${route} at ${name}`).toEqual([]);
        const file = route.replace(detail, "/asset").replace(asset.job, "job").replace(/[/?=]+/g, "-").replace(/^-|-$/g, "") || "overview";
        await page.screenshot({ path: `test-results/screens/${name}-${file}.png` });
      }
    }
    await openWorkspace(page, "Synthetic Demo");
    await page.goto("/findings?state=all&q=CVE-2021-41773");
    await page.locator("td a[href^='/findings/']").first().waitFor();
    const finding = await page.locator("td a[href^='/findings/']").first().getAttribute("href");
    for (const route of ["/", ...INTELLIGENCE, finding!]) {
      await page.goto(route);
      await settle(page);
      if (route === "/graph") await page.locator(".graph-canvas canvas").first().waitFor();
      expect.soft(await layoutProblems(page), `demo ${route} at ${name}`).toEqual([]);
      if (["1440", "390"].includes(name)) {
        expect.soft(await accessible(page), `axe demo ${route} at ${name}`).toEqual([]);
        const file = route === finding ? "finding" : route.replace(/[/?=]+/g, "-").replace(/^-|-$/g, "") || "overview";
        await page.screenshot({ path: `test-results/screens/${name}-demo-${file}.png` });
      }
    }
    await openWorkspace(page, "Local Lab");
    // Dialogs and the drawer must fit and scroll too.
    await page.goto("/scopes");
    await settle(page);
    await page.getByRole("button", { name: "Start scan" }).first().click();
    await expect(page.getByText("Exact starting target")).toBeVisible();
    expect.soft(await layoutProblems(page), `scan dialog at ${name}`).toEqual([]);
    if (["1440", "390"].includes(name)) {
      expect.soft(await accessible(page), `axe scan dialog at ${name}`).toEqual([]);
      await page.screenshot({ path: `test-results/screens/${name}-dialog.png` });
    }
    await page.keyboard.press("Escape");
    await page.goto("/evidence");
    await settle(page);
    await page.getByRole("link", { name: "View", exact: true }).first().click();
    await expect(page.getByRole("heading", { name: "Stored content", exact: true })).toBeVisible();
    expect.soft(await layoutProblems(page), `evidence drawer at ${name}`).toEqual([]);
    if (["1440", "390"].includes(name)) {
      expect.soft(await accessible(page), `axe evidence drawer at ${name}`).toEqual([]);
      await page.screenshot({ path: `test-results/screens/${name}-drawer.png` });
    }
  });
}

test("the public seed workspace is accessible and fits", async ({ page }) => {
  await signIn(page);
  await openWorkspace(page, "AU Public Seed");
  for (const route of ["/", "/assets", "/scopes"]) {
    await page.goto(route);
    await settle(page);
    expect.soft(await layoutProblems(page), route).toEqual([]);
    expect.soft(await accessible(page), route).toEqual([]);
  }
  await page.goto("/assets");
  await settle(page);
  await page.screenshot({ path: "test-results/screens/1440-seed-assets.png" });
});

test("core work is possible with the keyboard alone", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByLabel("Username")).toBeFocused();
  await page.keyboard.type("admin");
  await page.keyboard.press("Tab");
  await page.keyboard.type("e2e-only-password");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: "Exposure overview" })).toBeVisible();
  await page.goto("/scopes");
  await settle(page);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main")).toBeFocused();
  const start = page.getByRole("button", { name: "Start scan" }).first();
  for (let i = 0; i < 20 && !(await start.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(start).toBeFocused();
  expect(await start.evaluate((el) => getComputedStyle(el).outlineStyle)).not.toBe("none");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(start).toBeFocused();
});

test("the small-screen menu opens, closes and navigates", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  const menu = page.getByRole("button", { name: "Menu", exact: true });
  await menu.click();
  await expect(page.getByRole("link", { name: "Evidence" })).toBeVisible();
  expect(await layoutProblems(page)).toEqual([]);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("link", { name: "Evidence" })).toBeHidden();
  await menu.click();
  await page.getByRole("link", { name: "Evidence" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Evidence" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeHidden();
});

test("phones can sort without table headers", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page);
  await page.goto("/endpoints");
  await page.getByLabel("Sort by").selectOption("-path");
  await expect(page).toHaveURL(/sort=-path/);
  await expect(page.getByRole("button", { name: "Path" })).toHaveCount(0);
});
