import { assertNoBrowserErrors, expect, openWorkbench, test } from "./fixtures";
import { STUDIO_ROOT_TEST_IDS } from "./studioRegistry";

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
});
