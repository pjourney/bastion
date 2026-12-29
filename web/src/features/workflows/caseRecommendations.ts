import type {
  AchMatrix,
  AuditVerifyReport,
  Entity,
  Finding,
  Hypothesis,
  Marking,
  Proposal,
  Relationship,
} from "../../api/types";
import { pendingCount } from "../proposals/proposalSummary";
import type { StudioId } from "./workflowCatalog";

export type RecommendationPriority = "high" | "medium" | "low";

export type CaseRecommendation = {
  id: string;
  priority: RecommendationPriority;
  title: string;
  reason: string;
  targetStudio: StudioId;
  workflowId?: string;
  ctaLabel: string;
};

export type CaseRecommendationInput = {
  entities: readonly Entity[];
  relationships: readonly Relationship[];
  findings: readonly Finding[];
  proposals: readonly Proposal[];
  hypotheses: readonly Hypothesis[];
  achMatrix?: AchMatrix | null;
  blindSpotCount?: number;
  healthIssueCount?: number;
  snapshotCount?: number;
  audit?: AuditVerifyReport | null;
  caseMarking?: Marking;
};

const PRIORITY_RANK: Record<RecommendationPriority, number> = {
  high: 0,
  medium: 1,
  low: 2,
};

const RULE_RANK: Record<string, number> = {
  "review-pending-proposals": 0,
  "triage-first-target": 1,
  "repair-audit-chain": 2,
  "test-hypotheses-blind-spots": 3,
  "verify-tlp-release-gate": 4,
  "review-snapshot-delta": 5,
};

const TLP_MARKINGS: ReadonlySet<Marking> = new Set([
  "tlp:clear",
  "tlp:green",
  "tlp:amber",
  "tlp:amber+strict",
  "tlp:red",
]);

function compareRecommendations(left: CaseRecommendation, right: CaseRecommendation): number {
  const priorityDelta = PRIORITY_RANK[left.priority] - PRIORITY_RANK[right.priority];
  if (priorityDelta !== 0) {
    return priorityDelta;
  }
  const ruleDelta = (RULE_RANK[left.id] ?? 99) - (RULE_RANK[right.id] ?? 99);
  if (ruleDelta !== 0) {
    return ruleDelta;
  }
  return left.id.localeCompare(right.id);
}

function linkedEntityIds(relationships: readonly Relationship[]): Set<string> {
  const linked = new Set<string>();
  for (const relationship of relationships) {
    linked.add(relationship.from_id);
    linked.add(relationship.to_id);
  }
  return linked;
}

function countUnlinkedEntities(
  entities: readonly Entity[],
  relationships: readonly Relationship[],
): number {
  const linked = linkedEntityIds(relationships);
  return entities.filter((entity) => !linked.has(entity.id)).length;
}

function countLowSourceEntities(entities: readonly Entity[]): number {
  return entities.filter((entity) => entity.source_ids.length === 0).length;
}

function hypothesisHasAchScore(hypothesis: Hypothesis, achMatrix: AchMatrix | null | undefined): boolean {
  if (!achMatrix) {
    return false;
  }
  const row = achMatrix.hypotheses.find((item) => item.hypothesis_id === hypothesis.id);
  if (!row) {
    return false;
  }
  return row.supports_count + row.refutes_count + row.neutral_count > 0;
}

function countUnscoredHypotheses(
  hypotheses: readonly Hypothesis[],
  achMatrix: AchMatrix | null | undefined,
): number {
  return hypotheses.filter(
    (hypothesis) => hypothesis.status !== "archived" && !hypothesisHasAchScore(hypothesis, achMatrix),
  ).length;
}

function countOpenHypotheses(hypotheses: readonly Hypothesis[]): number {
  return hypotheses.filter((hypothesis) => hypothesis.status === "open").length;
}

function pendingMergeProposalCount(proposals: readonly Proposal[]): number {
  return proposals.filter(
    (proposal) => proposal.status === "pending" && proposal.action.action === "PROPOSE_RESOLVE",
  ).length;
}

function markedFindingCount(findings: readonly Finding[]): number {
  return findings.filter((finding) => TLP_MARKINGS.has(finding.marking)).length;
}

function isEmptyCase(input: CaseRecommendationInput): boolean {
  return input.entities.length === 0 && input.findings.length === 0 && input.hypotheses.length === 0;
}

function pendingProposalRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  const pending = pendingCount([...input.proposals]);
  if (pending === 0) {
    return null;
  }
  const mergePending = pendingMergeProposalCount(input.proposals);
  if (mergePending > 0) {
    return {
      id: "review-pending-proposals",
      priority: "high",
      title: `Review ${pending} pending AI/merge proposals`,
      reason: `${mergePending} pending merge ${mergePending === 1 ? "proposal needs" : "proposals need"} identity review before the case graph is trusted.`,
      targetStudio: "resolution",
      workflowId: "resolve-duplicate-identities",
      ctaLabel: "Start Workflow",
    };
  }
  return {
    id: "review-pending-proposals",
    priority: "high",
    title: `Review ${pending} pending AI/merge proposals`,
    reason: "Human-in-the-loop review is waiting. Nothing writes until an analyst accepts or rejects each proposal.",
    targetStudio: "proposals",
    ctaLabel: "Open Studio",
  };
}

function emptyCaseRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  if (!isEmptyCase(input)) {
    return null;
  }
  return {
    id: "triage-first-target",
    priority: "high",
    title: "Triage your first target",
    reason: "This case has no entities, findings, or hypotheses yet. Start with collection, identity, and a first brief.",
    targetStudio: "playbooks",
    workflowId: "triage-new-target",
    ctaLabel: "Start Workflow",
  };
}

function auditRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  if (!input.audit || input.audit.valid) {
    return null;
  }
  return {
    id: "repair-audit-chain",
    priority: "high",
    title: "Verify the broken audit chain",
    reason: input.audit.error?.trim() || "SHA-256 audit verification failed. Inspect the custody ledger before release.",
    targetStudio: "auditChain",
    ctaLabel: "Open Studio",
  };
}

function hypothesesAndGapsRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  if (isEmptyCase(input)) {
    return null;
  }
  const unlinked = countUnlinkedEntities(input.entities, input.relationships);
  const lowSource = countLowSourceEntities(input.entities);
  const unscored = countUnscoredHypotheses(input.hypotheses, input.achMatrix);
  const openHypotheses = countOpenHypotheses(input.hypotheses);
  const blindSpots = input.blindSpotCount ?? 0;
  const healthIssues = input.healthIssueCount ?? 0;
  if (
    unlinked === 0 &&
    lowSource === 0 &&
    unscored === 0 &&
    openHypotheses === 0 &&
    blindSpots === 0 &&
    healthIssues === 0
  ) {
    return null;
  }
  const competing = Math.max(openHypotheses, unscored, input.hypotheses.length);
  const subjectCount =
    competing > 0 ? competing : Math.max(unlinked, lowSource, blindSpots, healthIssues);
  const title = `Test ${subjectCount} competing hypotheses & check blind spots`;
  const reasons: string[] = [];
  if (unscored > 0) {
    reasons.push(
      `${unscored} ${unscored === 1 ? "hypothesis has" : "hypotheses have"} no ACH evidence scores`,
    );
  } else if (openHypotheses > 0) {
    reasons.push(
      `${openHypotheses} open ${openHypotheses === 1 ? "hypothesis still needs" : "hypotheses still need"} a competing-hypothesis pass`,
    );
  }
  if (unlinked > 0) {
    reasons.push(`${unlinked} ${unlinked === 1 ? "entity is" : "entities are"} unlinked`);
  }
  if (lowSource > 0) {
    reasons.push(`${lowSource} ${lowSource === 1 ? "entity has" : "entities have"} no cited sources`);
  }
  if (blindSpots > 0) {
    reasons.push(`${blindSpots} coverage ${blindSpots === 1 ? "gap is" : "gaps are"} open`);
  }
  if (healthIssues > 0) {
    reasons.push(
      `${healthIssues} ontology health ${healthIssues === 1 ? "issue is" : "issues are"} high or critical`,
    );
  }
  return {
    id: "test-hypotheses-blind-spots",
    priority: unscored > 0 || blindSpots > 0 || healthIssues > 0 ? "high" : "medium",
    title,
    reason: `${reasons.join("; ")}.`,
    targetStudio: competing > 0 ? "ach" : "blindspotAnalysis",
    workflowId: "test-hypotheses-gaps",
    ctaLabel: "Start Workflow",
  };
}

function releaseGateRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  const marked = markedFindingCount(input.findings);
  if (marked === 0) {
    return null;
  }
  const ceiling = input.caseMarking && input.caseMarking !== "unmarked" ? input.caseMarking : "the case TLP ceiling";
  return {
    id: "verify-tlp-release-gate",
    priority: "medium",
    title: "Verify TLP redaction & release gate",
    reason: `${marked} ${marked === 1 ? "finding carries" : "findings carry"} a TLP marking. Preview redaction against ${ceiling} before the brief leaves the team.`,
    targetStudio: "redactionDiff",
    workflowId: "scrub-tlp-release-brief",
    ctaLabel: "Start Workflow",
  };
}

function snapshotRecommendation(input: CaseRecommendationInput): CaseRecommendation | null {
  if (input.snapshotCount === undefined || input.snapshotCount >= 2 || input.entities.length === 0) {
    return null;
  }
  return {
    id: "review-snapshot-delta",
    priority: "low",
    title: "Capture a second snapshot for delta review",
    reason:
      input.snapshotCount === 0
        ? "No collector snapshots are stored yet, so Snapshot Δ cannot show what changed."
        : "Only one collector snapshot is stored. A second snapshot unlocks the delta studio.",
    targetStudio: "snapshots",
    ctaLabel: "Open Studio",
  };
}

/** Deterministic next-best-action list from live case state. No randomness or stored UI prefs. */
export function computeCaseRecommendations(input: CaseRecommendationInput): CaseRecommendation[] {
  const recommendations = [
    pendingProposalRecommendation(input),
    emptyCaseRecommendation(input),
    auditRecommendation(input),
    hypothesesAndGapsRecommendation(input),
    releaseGateRecommendation(input),
    snapshotRecommendation(input),
  ].filter((item): item is CaseRecommendation => item !== null);
  return recommendations.sort(compareRecommendations);
}
