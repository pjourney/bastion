import {
  assertNoBrowserErrors,
  expect,
  openStudio,
  openWorkbench,
  parseGraphNodeCount,
  test,
} from "./fixtures";
import { STUDIO_ROOT_TEST_IDS } from "./studioRegistry";

test.describe("workbench flows", () => {
  test("command palette finds a studio by name and opens it", async ({ page, consoleGuard }) => {
    await openWorkbench(page);
    await page.keyboard.press("Control+K");
    await expect(page.getByTestId("command-palette")).toBeVisible();
    await page.getByTestId("palette-input").fill("Health");
    await expect(page.getByTestId("palette-studio-health")).toBeVisible();
    await page.getByTestId("palette-studio-health").click();
    await expect(page.getByTestId("command-palette")).toHaveCount(0);
    await expect(page.getByTestId(STUDIO_ROOT_TEST_IDS.health)).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });

  test("guided workflow starts and the stepper advances", async ({ page, consoleGuard }) => {
    await openWorkbench(page);
    await page.getByTestId("rail-workflows").click();
    await expect(page.getByTestId("workflow-launcher")).toBeVisible();
    await page.getByTestId("workflow-start-triage-new-target").click();
    await expect(page.getByTestId("workflow-stepper")).toBeVisible();
    await expect(page.getByTestId("workflow-step-0")).toHaveAttribute("data-state", "active");
    await expect(page.getByTestId(STUDIO_ROOT_TEST_IDS.playbooks)).toBeVisible();
    await page.getByTestId("workflow-next").click();
    await expect(page.getByTestId("workflow-step-1")).toHaveAttribute("data-state", "active");
    await expect(page.getByTestId("workflow-step-0")).toHaveAttribute("data-state", "complete");
    await expect(page.getByTestId(STUDIO_ROOT_TEST_IDS.dossier360)).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });

  test("Search Around on the demo case expands the graph", async ({ page, consoleGuard }) => {
    await openStudio(page, "graph", STUDIO_ROOT_TEST_IDS.graph);
    const seed = page.getByTestId("graph-toolbar-seed");
    await expect(seed).toBeVisible();
    const seedValue = await seed.locator("option").nth(1).getAttribute("value");
    expect(seedValue, "demo case should expose a seed entity").toBeTruthy();
    await seed.selectOption(seedValue ?? "");
    await page.getByTestId("graph-toolbar-hops").selectOption("1");
    await page.getByTestId("graph-toolbar-search-around").click();
    const readout = page.getByTestId("graph-count-readout");
    await expect(readout).toBeVisible();
    await expect
      .poll(async () => parseGraphNodeCount((await readout.textContent()) ?? ""))
      .toBeGreaterThan(0);
    const oneHopCount = parseGraphNodeCount((await readout.textContent()) ?? "");
    await page.getByTestId("graph-toolbar-hops").selectOption("2");
    await page.getByTestId("graph-toolbar-search-around").click();
    await expect
      .poll(async () => parseGraphNodeCount((await readout.textContent()) ?? ""))
      .toBeGreaterThan(oneHopCount);
    assertNoBrowserErrors(consoleGuard);
  });

  test("Investigation Board auto-layout, save, reload, and reopen keep the cards", async ({
    page,
    consoleGuard,
  }) => {
    await openStudio(page, "board", STUDIO_ROOT_TEST_IDS.board);
    await page.getByTestId("board-new").click();
    await expect(page.getByTestId("board-autolayout")).toBeEnabled();
    await page.getByTestId("board-autolayout").click();
    const cards = page.getByTestId("board-card");
    await expect(cards.first()).toBeVisible();
    const cardCount = await cards.count();
    expect(cardCount).toBeGreaterThan(0);
    const titles = await cards.locator("div.truncate.text-\\[12px\\]").allTextContents();
    await page.getByTestId("board-save").click();
    await expect(page.getByTestId("board-dirty")).toHaveCount(0);
    await page.reload();
    await expect(page.getByTestId("case-switcher")).toBeVisible();
    await openStudio(page, "board", STUDIO_ROOT_TEST_IDS.board);
    await expect(page.getByTestId("board-card").first()).toBeVisible();
    await expect(page.getByTestId("board-card")).toHaveCount(cardCount);
    const reopenedTitles = await page
      .getByTestId("board-card")
      .locator("div.truncate.text-\\[12px\\]")
      .allTextContents();
    expect(reopenedTitles).toEqual(titles);
    assertNoBrowserErrors(consoleGuard);
  });

  test("Redaction Diff shows the TLP ceiling comparison", async ({ page, consoleGuard }) => {
    await openStudio(page, "redactionDiff", STUDIO_ROOT_TEST_IDS.redactionDiff);
    await expect(page.getByTestId("redaction-diff-baseline")).toBeVisible();
    await expect(page.getByTestId("redaction-diff-target")).toBeVisible();
    await expect(page.getByTestId("redaction-diff-kpis")).toBeVisible();
    await expect(page.getByTestId("redaction-diff-kept")).toBeVisible();
    await expect(page.getByTestId("redaction-diff-withheld")).toBeVisible();
    await expect(page.getByTestId("redaction-diff-baseline")).not.toHaveValue("");
    await expect(page.getByTestId("redaction-diff-target")).not.toHaveValue("");
    assertNoBrowserErrors(consoleGuard);
  });

  test("Packet Forensics loads the built-in sample and shows results", async ({
    page,
    consoleGuard,
  }) => {
    await openStudio(page, "pcap", STUDIO_ROOT_TEST_IDS.pcap);
    await page.getByTestId("pcap-load-sample").click();
    await expect(page.getByTestId("pcap-filename")).toBeVisible();
    await expect(page.getByTestId("pcap-packet-row").first()).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });

  test("YARA Signatures loads the built-in sample and shows results", async ({
    page,
    consoleGuard,
  }) => {
    await openStudio(page, "yara", STUDIO_ROOT_TEST_IDS.yara);
    await page.getByTestId("yara-scan-sample").click();
    await expect(page.getByTestId("yara-filename")).not.toHaveText("");
    await expect(page.getByTestId("yara-match-table")).toBeVisible();
    await expect(page.getByTestId("yara-match-row").first()).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });

  test("Binary Analysis loads the built-in sample and shows results", async ({
    page,
    consoleGuard,
  }) => {
    await openStudio(page, "binaryAnalysis", STUDIO_ROOT_TEST_IDS.binaryAnalysis);
    await page.getByTestId("binary-load-sample").click();
    await expect(page.getByTestId("binary-header-badges")).toBeVisible();
    await expect(page.getByTestId("binary-functions")).toBeVisible();
    await expect(page.getByTestId("binary-disassembly")).toBeVisible();
    assertNoBrowserErrors(consoleGuard);
  });
});
