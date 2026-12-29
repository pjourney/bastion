import { describe, expect, it } from "vitest";
import { APP_VIEWS } from "./splitState";
import { STUDIO_LOADERS, loadStudio, studioLoaderCoverageIsComplete } from "./studioRegistry";
import { focusedHubStudioIds } from "./prefetchStudios";

describe("studioRegistry", () => {
  it("covers every AppView exactly once", () => {
    expect(studioLoaderCoverageIsComplete()).toBe(true);
    expect(Object.keys(STUDIO_LOADERS).sort()).toEqual([...APP_VIEWS].sort());
    expect(APP_VIEWS).toHaveLength(50);
  });

  it("loads the workspace studio through the typed registry", async () => {
    const loaded = await loadStudio("workspace");
    expect(typeof loaded.default).toBe("function");
  });

  it("lists Focused rail hub studios for idle prefetch", () => {
    expect(focusedHubStudioIds()).toEqual([
      "workspace",
      "mission",
      "globalSearch",
      "dossier360",
      "triad",
      "board",
      "ach",
      "blindspotAnalysis",
      "playbooks",
      "evidenceVault",
      "briefing",
      "releaseReadiness",
    ]);
  });
});
