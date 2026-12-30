import AxeBuilder from "@axe-core/playwright";
import { assertNoBrowserErrors, expect, openStudio, test } from "./fixtures";
import { studioSweepEntries } from "./studioRegistry";

const STUDIOS = studioSweepEntries();
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

test.describe("studio sweep", () => {
  for (const studio of STUDIOS) {
    test(`${studio.label} (${studio.id}) renders without browser errors`, async ({
      page,
      consoleGuard,
    }) => {
      await openStudio(page, studio.id, studio.rootTestId);
      await expect(page.getByTestId(studio.rootTestId)).toBeVisible();
      await expect(page.getByTestId("studio-loading")).toHaveCount(0);
      const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
      const blocking = results.violations.filter(
        (violation) => violation.impact === "serious" || violation.impact === "critical",
      );
      expect(
        blocking,
        blocking
          .map((violation) => {
            const nodes = violation.nodes
              .slice(0, 4)
              .map((node) => node.target.join(" "))
              .join(", ");
            return `${violation.id} (${violation.impact}): ${nodes}`;
          })
          .join(" | "),
      ).toEqual([]);
      assertNoBrowserErrors(consoleGuard);
    });
  }
});
