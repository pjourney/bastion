import type { ComponentType } from "react";
import type { AppView } from "../../api/types";
import { APP_VIEWS } from "./splitState";

/** Studios take view-specific props; the canvas already supplies the matching set. */
export type StudioComponent = ComponentType<Record<string, unknown>>;
export type StudioModuleLoader = () => Promise<{ default: StudioComponent }>;

type NamedStudioModule = Record<string, unknown>;

function namedStudio(
  loader: () => Promise<NamedStudioModule>,
  exportName: string,
): StudioModuleLoader {
  return async () => {
    const loaded = await loader();
    const exported = loaded[exportName];
    if (typeof exported !== "function") {
      throw new Error(`Studio export ${exportName} is missing`);
    }
    return { default: exported as StudioComponent };
  };
}

/**
 * Single source of truth for studio code-splitting.
 * Every AppView maps to one dynamic import so the first load stays small.
 */
export const STUDIO_LOADERS: { readonly [K in AppView]: StudioModuleLoader } = {
  workspace: namedStudio(() => import("../../views/OverviewView"), "OverviewView"),
  mission: namedStudio(() => import("../operations/MissionControlView"), "MissionControlView"),
  portfolio: namedStudio(() => import("../portfolio/PortfolioStudio"), "PortfolioStudio"),
  globalSearch: namedStudio(() => import("../globalSearch/GlobalSearchStudio"), "GlobalSearchStudio"),
  ontology: namedStudio(() => import("../../views/OntologyView"), "OntologyView"),
  timeline: namedStudio(() => import("../timeline/CaseTimelineStudio"), "CaseTimelineStudio"),
  graph: namedStudio(() => import("../graph/GraphWorkbench"), "GraphWorkbench"),
  map: namedStudio(() => import("../geo/GeoMapStudio"), "GeoMapStudio"),
  triad: namedStudio(() => import("../triad/TriadWorkspace"), "TriadWorkspace"),
  ach: namedStudio(() => import("../ach/AchCorroborationStudio"), "AchCorroborationStudio"),
  oql: namedStudio(() => import("../oql/OqlStudio"), "OqlStudio"),
  queryBuilder: namedStudio(() => import("../queryBuilder/QueryBuilderStudio"), "QueryBuilderStudio"),
  intel: namedStudio(() => import("../intel/IntelWorkbench"), "IntelWorkbench"),
  dossier: namedStudio(() => import("../dossier/DossierComposer"), "DossierComposer"),
  briefing: namedStudio(() => import("../briefing/BriefingStudioView"), "BriefingStudioView"),
  notebook: namedStudio(() => import("../notebook/NotebookStudio"), "NotebookStudio"),
  lineage: namedStudio(() => import("../lineage/LineageStudio"), "LineageStudio"),
  dossier360: namedStudio(() => import("../dossier360/Dossier360Studio"), "Dossier360Studio"),
  pathfinding: namedStudio(() => import("../pathfinding/PathfindingStudio"), "PathfindingStudio"),
  compare: namedStudio(() => import("../compare/CompareStudio"), "CompareStudio"),
  temporalReplay: namedStudio(() => import("../temporalReplay/TemporalReplayStudio"), "TemporalReplayStudio"),
  health: namedStudio(() => import("../health/HealthStudio"), "HealthStudio"),
  bulkTriage: namedStudio(() => import("../bulkTriage/BulkTriageStudio"), "BulkTriageStudio"),
  relationships: namedStudio(() => import("../relationships/RelationshipStudio"), "RelationshipStudio"),
  evidenceVault: namedStudio(() => import("../evidenceVault/EvidenceVaultStudio"), "EvidenceVaultStudio"),
  assertionConflicts: namedStudio(
    () => import("../assertionConflicts/AssertionConflictsStudio"),
    "AssertionConflictsStudio",
  ),
  releaseReadiness: namedStudio(
    () => import("../releaseReadiness/ReleaseReadinessStudio"),
    "ReleaseReadinessStudio",
  ),
  redactionDiff: namedStudio(() => import("../redactionDiff/RedactionDiffStudio"), "RedactionDiffStudio"),
  binaryAnalysis: namedStudio(() => import("../binary/BinaryStudio"), "BinaryStudio"),
  caseCompare: namedStudio(() => import("../caseCompare/CaseCompareStudio"), "CaseCompareStudio"),
  achSensitivity: namedStudio(() => import("../achSensitivity/AchSensitivityStudio"), "AchSensitivityStudio"),
  egoNetwork: namedStudio(() => import("../egoNetwork/EgoNetworkStudio"), "EgoNetworkStudio"),
  temporalAnomalies: namedStudio(
    () => import("../temporalAnomalies/TemporalAnomaliesStudio"),
    "TemporalAnomaliesStudio",
  ),
  identifierCorrelation: namedStudio(
    () => import("../identifierCorrelation/IdentifierCorrelationStudio"),
    "IdentifierCorrelationStudio",
  ),
  blindspotAnalysis: namedStudio(
    () => import("../blindspotAnalysis/BlindspotAnalysisStudio"),
    "BlindspotAnalysisStudio",
  ),
  blueprints: namedStudio(() => import("../blueprints/BlueprintsStudio"), "BlueprintsStudio"),
  auditChain: namedStudio(() => import("../audit/AuditStudio"), "AuditStudio"),
  snapshots: namedStudio(() => import("../snapshots/SnapshotDeltaStudio"), "SnapshotDeltaStudio"),
  playbooks: namedStudio(() => import("../playbooks/PlaybookStudio"), "PlaybookStudio"),
  governance: namedStudio(() => import("../governance/GovernanceStudio"), "GovernanceStudio"),
  proposals: namedStudio(() => import("../proposals/ProposalStudio"), "ProposalStudio"),
  resolution: namedStudio(() => import("../resolution/ResolutionStudio"), "ResolutionStudio"),
  audit: namedStudio(() => import("../../views/AuditView"), "AuditView"),
  stix: namedStudio(() => import("../stix/StixInteropStudio"), "StixInteropStudio"),
  cases: namedStudio(() => import("../cases/CaseArchiveStudio"), "CaseArchiveStudio"),
  views: namedStudio(() => import("../views/ViewsStudio"), "ViewsStudio"),
  collectors: namedStudio(() => import("../collectors/CollectorStudio"), "CollectorStudio"),
  connectors: namedStudio(() => import("../connectors/ConnectorsStudio"), "ConnectorsStudio"),
  pcap: namedStudio(() => import("../pcap/PcapStudio"), "PcapStudio"),
  yara: namedStudio(() => import("../yara/YaraStudio"), "YaraStudio"),
  board: namedStudio(() => import("../board/BoardStudio"), "BoardStudio"),
};

export function studioLoaderCoverageIsComplete(): boolean {
  return APP_VIEWS.every((view) => typeof STUDIO_LOADERS[view] === "function");
}

export function loadStudio(view: AppView): Promise<{ default: StudioComponent }> {
  return STUDIO_LOADERS[view]();
}

export function prefetchStudio(view: AppView): void {
  void loadStudio(view).catch(() => undefined);
}
