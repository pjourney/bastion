import { assertNoBrowserErrors, expect, openStudio, test } from "./fixtures";
import { studioSweepEntries } from "./studioRegistry";

const STUDIOS = studioSweepEntries();

test.describe("studio sweep", () => {
  for (const studio of STUDIOS) {
    test(`${studio.label} (${studio.id}) renders without browser errors`, async ({
      page,
      consoleGuard,
    }) => {
      await openStudio(page, studio.id, studio.rootTestId);
      await expect(page.getByTestId(studio.rootTestId)).toBeVisible();
      assertNoBrowserErrors(consoleGuard);
    });
  }
});
