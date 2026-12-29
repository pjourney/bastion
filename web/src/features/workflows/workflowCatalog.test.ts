import { describe, expect, it } from "vitest";
import type { AppView } from "../../api/types";
import { APP_VIEWS } from "../workbench/splitState";
import { VIEW_LABELS } from "../workbench/splitState";
import {
  CORE_HUB_IDS,
  GUIDED_WORKFLOWS,
  STUDIO_INTENTS,
  searchIntentsAndWorkflows,
  studioIntentCoverageIsComplete,
  workflowById,
  type StudioId,
} from "./workflowCatalog";

const ALL_STUDIO_IDS = APP_VIEWS as readonly StudioId[];

type ListedStudioId = (typeof ALL_STUDIO_IDS)[number];
type MissingStudioId = Exclude<AppView, ListedStudioId>;
const studioIdsAreExhaustive: MissingStudioId extends never ? true : never = true;

describe("workflow catalog coverage", () => {
  it("treats StudioId as the existing AppView union with no second registry", () => {
    expect(studioIdsAreExhaustive).toBe(true);
    expect(ALL_STUDIO_IDS).toHaveLength(51);
    expect(studioIntentCoverageIsComplete()).toBe(true);
  });

  it("documents every studio in STUDIO_INTENTS with summary, whenToUse, keywords, and a core hub", () => {
    const documented = Object.keys(STUDIO_INTENTS).sort();
    expect(documented).toEqual([...ALL_STUDIO_IDS].sort());
    for (const studioId of ALL_STUDIO_IDS) {
      const intent = STUDIO_INTENTS[studioId];
      expect(intent.summary.length).toBeGreaterThan(0);
      expect(intent.whenToUse.length).toBeGreaterThan(0);
      expect(intent.keywords.length).toBeGreaterThan(0);
      expect(CORE_HUB_IDS).toContain(intent.coreHub);
      expect(VIEW_LABELS[studioId].length).toBeGreaterThan(0);
    }
  });

  it("ships the six high-value OSINT workflows with typed studio steps", () => {
    expect(GUIDED_WORKFLOWS.map((workflow) => workflow.id)).toEqual([
      "triage-new-target",
      "resolve-duplicate-identities",
      "trace-infrastructure-links",
      "test-hypotheses-gaps",
      "scrub-tlp-release-brief",
      "cross-case-investigation-sweep",
    ]);
    expect(GUIDED_WORKFLOWS.map((workflow) => workflow.title)).toEqual([
      "Triage a New Target",
      "Resolve Duplicate Identities",
      "Trace Infrastructure & Links",
      "Test Hypotheses & Check Gaps",
      "Scrub TLP & Release a Brief",
      "Cross-Case Investigation Sweep",
    ]);
    expect(workflowById("triage-new-target")?.steps.map((step) => step.studioId)).toEqual([
      "playbooks",
      "dossier360",
      "triad",
      "briefing",
    ]);
    expect(workflowById("resolve-duplicate-identities")?.steps.map((step) => step.studioId)).toEqual([
      "resolution",
      "dossier360",
      "graph",
    ]);
    expect(workflowById("trace-infrastructure-links")?.steps.map((step) => step.studioId)).toEqual([
      "globalSearch",
      "graph",
      "timeline",
      "dossier",
    ]);
    expect(workflowById("test-hypotheses-gaps")?.steps.map((step) => step.studioId)).toEqual([
      "blindspotAnalysis",
      "ach",
      "assertionConflicts",
      "dossier",
    ]);
    expect(workflowById("scrub-tlp-release-brief")?.steps.map((step) => step.studioId)).toEqual([
      "blindspotAnalysis",
      "releaseReadiness",
      "briefing",
      "cases",
    ]);
    expect(workflowById("cross-case-investigation-sweep")?.steps.map((step) => step.studioId)).toEqual([
      "globalSearch",
      "intel",
      "mission",
    ]);
    for (const workflow of GUIDED_WORKFLOWS) {
      expect(workflow.goal.length).toBeGreaterThan(0);
      expect(workflow.whenToUse.length).toBeGreaterThan(0);
      expect(workflow.keywords.length).toBeGreaterThan(0);
      expect(workflow.steps.length).toBeGreaterThan(1);
      const stepIds = new Set(workflow.steps.map((step) => step.id));
      expect(stepIds.size).toBe(workflow.steps.length);
      for (const step of workflow.steps) {
        expect(ALL_STUDIO_IDS).toContain(step.studioId);
        expect(step.title.length).toBeGreaterThan(0);
        expect(step.instruction.length).toBeGreaterThan(0);
      }
    }
  });
});

describe("searchIntentsAndWorkflows", () => {
  it("returns every workflow and studio for a blank query", () => {
    const hits = searchIntentsAndWorkflows("   ");
    expect(hits.filter((hit) => hit.kind === "workflow")).toHaveLength(6);
    expect(hits.filter((hit) => hit.kind === "studio")).toHaveLength(51);
  });

  it("ranks the duplicate-identity workflow and resolution studio for merge language", () => {
    const hits = searchIntentsAndWorkflows("merge");
    expect(hits[0]).toMatchObject({ kind: "workflow", id: "resolve-duplicate-identities" });
    expect(hits.some((hit) => hit.kind === "studio" && hit.id === "resolution")).toBe(true);
  });

  it("surfaces TLP release work for scrub and tlp queries", () => {
    const scrubHits = searchIntentsAndWorkflows("scrub");
    expect(scrubHits[0]).toMatchObject({ kind: "workflow", id: "scrub-tlp-release-brief" });
    const tlpHits = searchIntentsAndWorkflows("tlp");
    expect(tlpHits.some((hit) => hit.kind === "workflow" && hit.id === "scrub-tlp-release-brief")).toBe(
      true,
    );
    expect(tlpHits.some((hit) => hit.kind === "studio" && hit.id === "releaseReadiness")).toBe(true);
  });

  it("matches plain-English intent keywords that are absent from studio labels", () => {
    expect(searchIntentsAndWorkflows("duplicates").some((hit) => hit.id === "resolution")).toBe(true);
    expect(searchIntentsAndWorkflows("gaps").some((hit) => hit.id === "blindspotAnalysis")).toBe(true);
    expect(searchIntentsAndWorkflows("who owns").some((hit) => hit.id === "dossier360")).toBe(true);
    expect(searchIntentsAndWorkflows("shared infra").some((hit) => hit.id === "intel")).toBe(true);
    expect(searchIntentsAndWorkflows("export").some((hit) => hit.id === "cases")).toBe(true);
    expect(searchIntentsAndWorkflows("triage")[0]).toMatchObject({
      kind: "workflow",
      id: "triage-new-target",
    });
  });

  it("returns no hits when nothing matches", () => {
    expect(searchIntentsAndWorkflows("zzzz-no-intent")).toEqual([]);
  });
});
