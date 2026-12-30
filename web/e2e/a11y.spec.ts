import type { Locator, Page } from "@playwright/test";
import { assertNoBrowserErrors, expect, openWorkbench, test } from "./fixtures";
import { STUDIO_ROOT_TEST_IDS } from "./studioRegistry";

type Box = { top: number; bottom: number; left: number; right: number };

function backgroundAlpha(color: string): number {
  if (color === "transparent") {
    return 0;
  }
  const slash = color.match(/\/\s*([0-9.]+)\s*\)$/);
  if (slash?.[1] !== undefined) {
    return Number(slash[1]);
  }
  const rgba = color.match(
    /^rgba?\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+(?:\s*,\s*([0-9.]+))?\s*\)$/,
  );
  if (rgba) {
    return rgba[1] === undefined ? 1 : Number(rgba[1]);
  }
  if (color.startsWith("rgb(") || color.startsWith("oklab(") || color.startsWith("color(")) {
    return 1;
  }
  return 0;
}

async function expectOpaquePanel(panel: Locator): Promise<void> {
  const paint = await panel.evaluate((element) => {
    const style = getComputedStyle(element);
    return { background: style.backgroundColor, opacity: style.opacity };
  });
  expect(backgroundAlpha(paint.background), `panel background ${paint.background}`).toBe(1);
  expect(Number(paint.opacity), "panel opacity").toBe(1);
}

async function expectNoOverlappingRows(page: Page, selector: string): Promise<void> {
  const boxes = await page.locator(selector).evaluateAll((elements) =>
    elements.map((element) => {
      const rect = element.getBoundingClientRect();
      return { top: rect.top, bottom: rect.bottom, left: rect.left, right: rect.right };
    }),
  );
  expect(boxes.length).toBeGreaterThan(1);
  for (let index = 0; index < boxes.length; index += 1) {
    const current = boxes[index] as Box;
    expect(current.bottom).toBeGreaterThan(current.top);
    for (let other = index + 1; other < boxes.length; other += 1) {
      const next = boxes[other] as Box;
      const overlaps =
        current.left < next.right &&
        current.right > next.left &&
        current.top < next.bottom &&
        current.bottom > next.top;
      expect(overlaps, `rows ${index} and ${other} overlap`).toBe(false);
    }
  }
}

test.describe("keyboard accessibility", () => {
  test("opens the command palette and jumps to a studio with the keyboard only", async ({
    page,
    consoleGuard,
  }) => {
    await openWorkbench(page);
    await page.keyboard.press("Control+K");
    await expect(page.getByTestId("command-palette")).toBeVisible();
    await expect(page.getByTestId("palette-input")).toBeFocused();
    await expect(page.getByTestId("palette-input")).toHaveAttribute("role", "combobox");
    await page.keyboard.type("Health");
    await expect(page.getByTestId("palette-studio-health")).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("command-palette")).toHaveCount(0);
    await expect(page.getByTestId(STUDIO_ROOT_TEST_IDS.health)).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });

  test("opens and closes a dialog with Escape and restores focus", async ({
    page,
    consoleGuard,
  }) => {
    await openWorkbench(page);
    const helpButton = page.getByTestId("open-shortcut-help");
    await helpButton.focus();
    await expect(helpButton).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("shortcut-help")).toBeVisible();
    await expect(page.getByRole("dialog", { name: "Keyboard Shortcuts" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("shortcut-help")).toHaveCount(0);
    await expect(helpButton).toBeFocused();
    assertNoBrowserErrors(consoleGuard);
  });

  test("tabs through the left rail", async ({ page, consoleGuard }) => {
    await openWorkbench(page);
    await page.keyboard.press("Tab");
    await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
    const rail = page.getByTestId("left-rail");
    await expect(rail).toHaveAttribute("aria-label", "Primary");
    const focusedIds: string[] = [];
    for (let step = 0; step < 12; step += 1) {
      await page.keyboard.press("Tab");
      const testId = await page.evaluate(() => {
        const active = document.activeElement;
        return active instanceof HTMLElement ? active.getAttribute("data-testid") : null;
      });
      if (testId) {
        focusedIds.push(testId);
      }
      const inRail = await rail.evaluate((element) => element.contains(document.activeElement));
      if (inRail && focusedIds.some((id) => id.startsWith("rail-") || id.startsWith("nav-"))) {
        break;
      }
    }
    expect(
      focusedIds.some((id) => id.startsWith("rail-") || id.startsWith("nav-")),
      `expected rail controls in tab order, saw ${focusedIds.join(", ")}`,
    ).toBe(true);
    assertNoBrowserErrors(consoleGuard);
  });

  test("does not fire navigation chords while typing in an input", async ({
    page,
    consoleGuard,
  }) => {
    await openWorkbench(page);
    await page.getByTestId("rail-mode-all").click();
    const filter = page.getByTestId("rail-filter");
    await filter.focus();
    await page.keyboard.type("g");
    await page.keyboard.type("g");
    await expect(filter).toHaveValue("gg");
    await expect(page.getByTestId("graph-workbench")).toHaveCount(0);
    assertNoBrowserErrors(consoleGuard);
  });

  for (const viewport of [
    { width: 1024, height: 640 },
    { width: 1440, height: 900 },
  ]) {
    test(`keeps the command palette opaque with non-overlapping result rows at ${viewport.width}x${viewport.height}`, async ({
      page,
      consoleGuard,
    }) => {
      await page.setViewportSize(viewport);
      await openWorkbench(page);
      await page.keyboard.press("Control+K");
      const panel = page.getByTestId("command-palette-panel");
      await expect(panel).toBeVisible();
      await expectOpaquePanel(panel);
      await expectNoOverlappingRows(page, '[data-testid="palette-list"] [role="option"]');
      assertNoBrowserErrors(consoleGuard);
    });

    test(`keeps the shortcut dialog opaque with non-overlapping rows at ${viewport.width}x${viewport.height}`, async ({
      page,
      consoleGuard,
    }) => {
      await page.setViewportSize(viewport);
      await openWorkbench(page);
      await page.getByTestId("open-shortcut-help").click();
      const panel = page.getByTestId("shortcut-help-panel");
      await expect(panel).toBeVisible();
      await expectOpaquePanel(panel);
      await expectNoOverlappingRows(page, '[data-testid="shortcut-help-panel"] li');
      assertNoBrowserErrors(consoleGuard);
    });
  }
});
