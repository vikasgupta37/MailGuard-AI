import { chromium, expect } from "@playwright/test";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const output = path.join(root, "evaluation/results");
const browser = await chromium.launch({
  channel: process.env.MAILGUARD_BROWSER || "chrome",
  headless: true,
});
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  recordVideo: {
    dir: path.join(root, ".local/video"),
    size: { width: 1440, height: 900 },
  },
});
const page = await context.newPage();
const failures = [];
page.on("pageerror", (e) => failures.push(e.message));
const pause = () => page.waitForTimeout(1300);
try {
  await page.goto("http://127.0.0.1:5173");
  await expect(
    page.getByRole("heading", { name: "Workspace sign in" }),
  ).toBeVisible();
  await page.screenshot({ path: path.join(output, "login.png") });
  await page.getByLabel("Analyst access code").fill("incorrect-demo-code");
  await page.getByRole("button", { name: "Sign in as analyst" }).click();
  await expect(page.getByRole("alert")).toContainText(
    "Invalid local analyst code",
  );
  await page.getByRole("button", { name: "Reporter", exact: true }).click();
  await page.getByRole("button", { name: "Continue as reporter" }).click();
  await expect(
    page.getByRole("heading", { name: "Security overview" }),
  ).toBeVisible();
  await expect(page.locator("tbody tr")).toHaveCount(6);
  await page.screenshot({ path: path.join(output, "dashboard.png") });
  await pause();
  await page
    .getByRole("button", { name: "Analyze email", exact: true })
    .last()
    .click();
  await page.getByRole("button", { name: "Run analysis" }).click();
  await expect(
    page.getByRole("heading", { name: "Evidence explorer" }),
  ).toBeVisible();
  await page.locator("details summary").first().click();
  await pause();
  await page
    .getByLabel("Local analyst code")
    .fill(
      (
        await fs.readFile(path.join(root, ".local/analyst-code"), "utf8")
      ).trim(),
    );
  await page.getByRole("button", { name: "Unlock review" }).click();
  await page.getByRole("button", { name: "Simulate notice" }).click();
  await expect(page.getByRole("alert")).toContainText("needs analyst approval");
  await pause();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await page.getByRole("button", { name: "Simulate notice" }).click();
  await expect(page.getByText(/Mock receipt · MOCK-/)).toBeVisible();
  await pause();
  await page.getByRole("button", { name: "Demo lab" }).click();
  const unknown = page.locator(".case").filter({ hasText: "Missing evidence" });
  await unknown.getByRole("button").click();
  await expect(unknown).toContainText("Observed inconclusive");
  const invalid = page
    .locator(".case")
    .filter({ hasText: "Malformed message" });
  await invalid.getByRole("button").click();
  await expect(invalid).toContainText("invalid (422)");
  await pause();
  await page.getByRole("button", { name: "History", exact: true }).click();
  await page
    .getByRole("combobox", { name: "Filter verdict" })
    .selectOption("spam");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("button", { name: "Open navigation" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page
    .getByRole("button", { name: "Analyze email", exact: true })
    .first()
    .click();
  await expect(
    page.getByRole("heading", { name: "Email intake" }),
  ).toBeVisible();
  const oldToken = await page.evaluate(() =>
    sessionStorage.getItem("mg-session"),
  );
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(
    page.getByRole("heading", { name: "Workspace sign in" }),
  ).toBeVisible();
  const revoked = await context.request.get(
    "http://127.0.0.1:5173/api/v1/session",
    { headers: { Authorization: "Bearer " + oldToken } },
  );
  expect(revoked.status()).toBe(401);
  await page
    .getByLabel("Analyst access code")
    .fill(
      (
        await fs.readFile(path.join(root, ".local/analyst-code"), "utf8")
      ).trim(),
    );
  await page.getByRole("button", { name: "Sign in as analyst" }).click();
  await expect(
    page.getByRole("heading", { name: "Security overview" }),
  ).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(page.getByText("Simulated analyst")).toBeVisible();
  if (failures.length) throw Error(failures.join("\n"));
  await context.close();
  await page.video().saveAs(path.join(output, "mailguard-demo.webm"));
  console.log(
    "Browser smoke passed: intake, evidence, review denial, approval, receipt, scenarios, history, mobile navigation.",
  );
} finally {
  await browser.close();
}
