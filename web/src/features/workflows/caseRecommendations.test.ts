import { describe, expect, it } from "vitest";
import type {
  AchMatrix,
  AuditVerifyReport,
  Entity,
  Finding,
  Hypothesis,
  Proposal,
  Relationship,
} from "../../api/types";
import { computeCaseRecommendations, type CaseRecommendationInput } from "./caseRecommendations";

function entityFixture(overrides: Partial<Entity> = {}): Entity {
  return {
    id: "e1",
    investigation_id: "c1",
    seq: 1,
    kind: "domain",
    value: "example.com",
    label: "Example",
    notes: "",
    provenance: "collected",
    fields: [],
    source_ids: ["s1"],
    created_at: "2024-01-01T00:00:00Z",
    updated_at: "2024-01-01T00:00:00Z",
    ...overrides,
  };
}

function relationshipFixture(overrides: Partial<Relationship> = {}): Relationship {
  return {
    id: "r1",
    investigation_id: "c1",
    seq: 1,
    from_id: "e1",
    to_id: "e2",
    kind: "resolves_to",
    provenance: "collected",
    confidence: "high",
    notes: "",
    source_ids: ["s1"],
    created_at: "2024-01-01T00:00:00Z",
    ...overrides,
  };
}

function findingFixture(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "f1",
    investigation_id: "c1",
    seq: 1,
    title: "Hosted on shared infra",
    details: "",
    confidence: "medium",
    provenance: "analyst",
    source_ids: ["s1"],
    marking: "tlp:amber",
    created_at: "2024-01-01T00:00:00Z",
    updated_at: "2024-01-01T00:00:00Z",
    ...overrides,
  };
}

function hypothesisFixture(overrides: Partial<Hypothesis> = {}): Hypothesis {
  return {
    id: "h1",
    investigation_id: "c1",
    seq: 1,
    title: "Actor A owns the domain",
    statement: "Actor A controls example.com",
    status: "open",
    marking: "tlp:amber",
    provenance: "analyst",
    created_at: "2024-01-01T00:00:00Z",
    updated_at: "2024-01-01T00:00:00Z",
    ...overrides,
  };
}

function proposalFixture(overrides: Partial<Proposal> = {}): Proposal {
  return {
    id: "p1",
    investigation_id: "c1",
    agent_run_id: "run-1",
    seq: 1,
    action: { action: "ADD_NOTE", body: "Check registrar" },
    status: "pending",
    created_at: "2024-01-01T00:00:00Z",
    ...overrides,
  };
}

function scoredMatrix(hypothesisId: string): AchMatrix {
  return {
    hypotheses: [
      {
        hypothesis_id: hypothesisId,
        seq: 1,
        title: "Actor A owns the domain",
        status: "open",
        supports_count: 2,
        refutes_count: 0,
        neutral_count: 0,
        inconsistency_score: 0,
        support_score: 2,
        rank: 1,
      },
    ],
    evidence: [],
  };
}

function emptyInput(overrides: Partial<CaseRecommendationInput> = {}): CaseRecommendationInput {
  return {
    entities: [],
    relationships: [],
    findings: [],
    proposals: [],
    hypotheses: [],
    achMatrix: null,
    blindSpotCount: 0,
    snapshotCount: 2,
    audit: { investigation_id: "c1", name: "Case", valid: true, entry_count: 1, head_hash: "abc", first_broken_index: null, error: null },
    caseMarking: "tlp:amber",
    ...overrides,
  };
}

describe("computeCaseRecommendations", () => {
  it("recommends first-target triage for an empty case", () => {
    const actual = computeCaseRecommendations(emptyInput());
    expect(actual.map((item) => item.id)).toEqual(["triage-first-target"]);
    expect(actual[0]?.title).toBe("Triage your first target");
    expect(actual[0]?.workflowId).toBe("triage-new-target");
    expect(actual[0]?.ctaLabel).toBe("Start Workflow");
    expect(actual[0]?.priority).toBe("high");
  });

  it("ranks pending HITL proposals ahead of other live work", () => {
    const actual = computeCaseRecommendations(
      emptyInput({
        entities: [entityFixture(), entityFixture({ id: "e2", seq: 2, value: "192.0.2.1" })],
        relationships: [relationshipFixture()],
        findings: [findingFixture()],
        hypotheses: [hypothesisFixture()],
        achMatrix: scoredMatrix("h1"),
        proposals: [
          proposalFixture(),
          proposalFixture({ id: "p2", seq: 2, status: "accepted" }),
        ],
      }),
    );
    expect(actual[0]?.id).toBe("review-pending-proposals");
    expect(actual[0]?.title).toBe("Review 1 pending AI/merge proposals");
    expect(actual[0]?.targetStudio).toBe("proposals");
    expect(actual[0]?.ctaLabel).toBe("Open Studio");
    expect(actual[0]?.workflowId).toBeUndefined();
  });

  it("starts duplicate-identity workflow when a merge proposal is pending", () => {
    const actual = computeCaseRecommendations(
      emptyInput({
        entities: [entityFixture()],
        proposals: [
          proposalFixture({
            action: { action: "PROPOSE_RESOLVE", entities: ["E-1", "E-2"] },
          }),
        ],
      }),
    );
    const hitl = actual.find((item) => item.id === "review-pending-proposals");
    expect(hitl?.workflowId).toBe("resolve-duplicate-identities");
    expect(hitl?.targetStudio).toBe("resolution");
    expect(hitl?.ctaLabel).toBe("Start Workflow");
  });

  it("recommends hypothesis testing when ACH scores or coverage are missing", () => {
    const actual = computeCaseRecommendations(
      emptyInput({
        entities: [
          entityFixture({ source_ids: [] }),
          entityFixture({ id: "e2", seq: 2, value: "192.0.2.1" }),
        ],
        hypotheses: [hypothesisFixture(), hypothesisFixture({ id: "h2", seq: 2, title: "Actor B" })],
        achMatrix: {
          hypotheses: [
            {
              hypothesis_id: "h1",
              seq: 1,
              title: "Actor A owns the domain",
              status: "open",
              supports_count: 0,
              refutes_count: 0,
              neutral_count: 0,
              inconsistency_score: 0,
              support_score: 0,
              rank: 1,
            },
          ],
          evidence: [],
        },
        blindSpotCount: 3,
      }),
    );
    const gaps = actual.find((item) => item.id === "test-hypotheses-blind-spots");
    expect(gaps?.title).toBe("Test 2 competing hypotheses & check blind spots");
    expect(gaps?.workflowId).toBe("test-hypotheses-gaps");
    expect(gaps?.reason).toContain("2 hypotheses have no ACH evidence scores");
    expect(gaps?.reason).toContain("2 entities are unlinked");
    expect(gaps?.reason).toContain("1 entity has no cited sources");
    expect(gaps?.reason).toContain("3 coverage gaps are open");
  });

  it("recommends the TLP release gate when marked findings exist", () => {
    const actual = computeCaseRecommendations(
      emptyInput({
        entities: [entityFixture(), entityFixture({ id: "e2", seq: 2 })],
        relationships: [relationshipFixture()],
        findings: [findingFixture(), findingFixture({ id: "f2", seq: 2, marking: "unmarked" })],
        hypotheses: [hypothesisFixture()],
        achMatrix: scoredMatrix("h1"),
      }),
    );
    const release = actual.find((item) => item.id === "verify-tlp-release-gate");
    expect(release?.title).toBe("Verify TLP redaction & release gate");
    expect(release?.targetStudio).toBe("redactionDiff");
    expect(release?.workflowId).toBe("scrub-tlp-release-brief");
  });

  it("surfaces a broken audit chain and stays deterministic across repeated calls", () => {
    const input = emptyInput({
      entities: [entityFixture()],
      audit: {
        investigation_id: "c1",
        name: "Case",
        valid: false,
        entry_count: 4,
        head_hash: "deadbeef",
        first_broken_index: 2,
        error: "hash mismatch at A-3",
      } satisfies AuditVerifyReport,
      snapshotCount: 0,
    });
    const first = computeCaseRecommendations(input);
    const second = computeCaseRecommendations(input);
    expect(first).toEqual(second);
    expect(first.map((item) => item.id)).toEqual([
      "repair-audit-chain",
      "test-hypotheses-blind-spots",
      "review-snapshot-delta",
    ]);
    expect(first[0]?.reason).toBe("hash mismatch at A-3");
  });

  it("omits snapshot advice when two snapshots already exist", () => {
    const actual = computeCaseRecommendations(
      emptyInput({
        entities: [entityFixture(), entityFixture({ id: "e2", seq: 2 })],
        relationships: [relationshipFixture()],
        hypotheses: [hypothesisFixture({ status: "supported" })],
        achMatrix: scoredMatrix("h1"),
        snapshotCount: 2,
      }),
    );
    expect(actual.some((item) => item.id === "review-snapshot-delta")).toBe(false);
  });
});
