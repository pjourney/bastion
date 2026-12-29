import { expect, test as base, type Page } from "@playwright/test";
import { readRuntimeState } from "./runtime";

export type ConsoleGuard = {
  pageErrors: string[];
  consoleErrors: string[];
};

async function openWorkbench(page: Page): Promise<void> {
  await page.goto("/");
  await expect(page.getByTestId("case-switcher")).toBeVisible();
  await expect(page.getByTestId("case-switcher")).toContainText(readRuntimeState().caseName);
}

export const test = base.extend<{ consoleGuard: ConsoleGuard }>({
  baseURL: async ({ browser: _browser }, use) => {
    await use(readRuntimeState().baseURL);
  },
  consoleGuard: async ({ page }, use) => {
    const guard: ConsoleGuard = { pageErrors: [], consoleErrors: [] };
    page.on("pageerror", (error) => {
      guard.pageErrors.push(error.message);
    });
    page.on("console", (message) => {
      if (message.type() === "error") {
        guard.consoleErrors.push(message.text());
      }
    });
    await use(guard);
  },
});

export { expect, openWorkbench };

export function assertNoBrowserErrors(guard: ConsoleGuard): void {
  expect(guard.pageErrors, `uncaught page errors: ${guard.pageErrors.join(" | ")}`).toEqual([]);
  expect(guard.consoleErrors, `console errors: ${guard.consoleErrors.join(" | ")}`).toEqual([]);
}

export async function openStudio(page: Page, studioId: string, rootTestId: string): Promise<void> {
  await page.goto(`/?view=${encodeURIComponent(studioId)}`);
  await expect(page.getByTestId("case-switcher")).toBeVisible();
  await expect(page.getByTestId(rootTestId)).toBeVisible();
}

export function parseGraphNodeCount(readout: string): number {
  const match = readout.trim().match(/^(\d+)n\s*\/\s*(\d+)e$/);
  if (!match || match[1] === undefined) {
    throw new Error(`unexpected graph count readout: ${readout}`);
  }
  return Number(match[1]);
}
