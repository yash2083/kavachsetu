import { defineConfig } from "@playwright/test";

const python = process.platform === "win32" ? "../backend/.venv/Scripts/python.exe" : "../backend/.venv/bin/python";

export default defineConfig({
  testDir: "e2e",
  // Later files use the data that the earlier workflow created.
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: Number(process.env.KAV_TEST_TIMEOUT ?? 60_000),
  expect: { timeout: Number(process.env.KAV_EXPECT_TIMEOUT ?? 5_000) },
  reporter: [["list"]],
  use: {
    baseURL: "http://127.0.0.1:8010",
    // Uses an installed browser, so there is nothing to download. Set KAV_BROWSER=msedge for Edge.
    channel: process.env.KAV_BROWSER ?? "chrome",
    screenshot: "only-on-failure",
  },
  webServer: {
    command: `"${python}" e2e/server.py`,
    url: "http://127.0.0.1:8010/api/v1/health",
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
