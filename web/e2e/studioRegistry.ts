import type { AppView } from "../src/api/types";
import { APP_VIEWS, VIEW_LABELS } from "../src/features/workbench/splitState";

/** Root `data-testid` rendered by each studio registered in `APP_VIEWS`. */
export const STUDIO_ROOT_TEST_IDS: { readonly [K in AppView]: string } = {
  workspace: "overview-view",
  mission: "mission-control-view",
  portfolio: "portfolio-studio",
  globalSearch: "global-search-studio",
  ontology: "ontology-view",
  timeline: "case-timeline-studio",
  graph: "graph-workbench",
  map: "geo-map-studio",
  triad: "triad-workspace",
  ach: "ach-corroboration-studio",
  oql: "oql-studio",
  queryBuilder: "query-builder-studio",
  intel: "intel-workbench",
  dossier: "dossier-composer",
  briefing: "briefing-studio",
  notebook: "notebook-studio",
  lineage: "lineage-studio",
  dossier360: "dossier360-studio",
  pathfinding: "pathfinding-studio",
  compare: "compare-studio",
  temporalReplay: "temporal-replay-studio",
  health: "health-studio",
  bulkTriage: "bulk-triage-studio",
  relationships: "relationship-studio",
  evidenceVault: "evidence-vault-studio",
  assertionConflicts: "assertion-conflicts-studio",
  releaseReadiness: "release-readiness-studio",
  redactionDiff: "redaction-diff-studio",
  binaryAnalysis: "binary-studio",
  caseCompare: "case-compare-studio",
  achSensitivity: "ach-sensitivity-studio",
  egoNetwork: "ego-network-studio",
  temporalAnomalies: "temporal-anomalies-studio",
  identifierCorrelation: "identifier-correlation-studio",
  blindspotAnalysis: "blindspot-analysis-studio",
  blueprints: "blueprints-studio",
  auditChain: "audit-studio",
  snapshots: "snapshot-delta-studio",
  playbooks: "playbook-studio",
  governance: "governance-studio",
  proposals: "proposal-studio",
  resolution: "resolution-studio",
  audit: "audit-view",
  stix: "stix-studio",
  cases: "case-archive-studio",
  views: "views-studio",
  collectors: "collector-studio",
  pcap: "pcap-studio",
  yara: "yara-studio",
  board: "board-studio",
  connectors: "connectors-studio",
};

export type StudioSweepEntry = {
  id: AppView;
  label: string;
  rootTestId: string;
};

/** Generate the studio sweep from the workbench registry — never a hardcoded count. */
export function studioSweepEntries(): StudioSweepEntry[] {
  return APP_VIEWS.map((id) => ({
    id,
    label: VIEW_LABELS[id],
    rootTestId: STUDIO_ROOT_TEST_IDS[id],
  }));
}
