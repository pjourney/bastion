import { lazy, type ComponentType, type LazyExoticComponent } from "react";
import type { AppView } from "../../api/types";
import { STUDIO_LOADERS } from "./studioRegistry";

type StudioOf<TModule, TKey extends keyof TModule> = TModule[TKey] extends ComponentType<infer TProps>
  ? ComponentType<TProps>
  : never;

function lazyNamed<TModule, TKey extends keyof TModule>(
  view: AppView,
  _exportName: TKey,
): LazyExoticComponent<StudioOf<TModule, TKey>> {
  return lazy(STUDIO_LOADERS[view] as () => Promise<{ default: StudioOf<TModule, TKey> }>);
}

export function createLazyStudios() {
  return {
    workspace: lazyNamed<typeof import("../../views/OverviewView"), "OverviewView">(
      "workspace",
      "OverviewView",
    ),
    mission: lazyNamed<typeof import("../operations/MissionControlView"), "MissionControlView">(
      "mission",
      "MissionControlView",
    ),
    portfolio: lazyNamed<typeof import("../portfolio/PortfolioStudio"), "PortfolioStudio">(
      "portfolio",
      "PortfolioStudio",
    ),
    globalSearch: lazyNamed<typeof import("../globalSearch/GlobalSearchStudio"), "GlobalSearchStudio">(
      "globalSearch",
      "GlobalSearchStudio",
    ),
    ontology: lazyNamed<typeof import("../../views/OntologyView"), "OntologyView">(
      "ontology",
      "OntologyView",
    ),
    timeline: lazyNamed<typeof import("../timeline/CaseTimelineStudio"), "CaseTimelineStudio">(
      "timeline",
      "CaseTimelineStudio",
    ),
    graph: lazyNamed<typeof import("../graph/GraphWorkbench"), "GraphWorkbench">(
      "graph",
      "GraphWorkbench",
    ),
    map: lazyNamed<typeof import("../geo/GeoMapStudio"), "GeoMapStudio">("map", "GeoMapStudio"),
    triad: lazyNamed<typeof import("../triad/TriadWorkspace"), "TriadWorkspace">(
      "triad",
      "TriadWorkspace",
    ),
    ach: lazyNamed<typeof import("../ach/AchCorroborationStudio"), "AchCorroborationStudio">(
      "ach",
      "AchCorroborationStudio",
    ),
    oql: lazyNamed<typeof import("../oql/OqlStudio"), "OqlStudio">("oql", "OqlStudio"),
    queryBuilder: lazyNamed<typeof import("../queryBuilder/QueryBuilderStudio"), "QueryBuilderStudio">(
      "queryBuilder",
      "QueryBuilderStudio",
    ),
    intel: lazyNamed<typeof import("../intel/IntelWorkbench"), "IntelWorkbench">(
      "intel",
      "IntelWorkbench",
    ),
    dossier: lazyNamed<typeof import("../dossier/DossierComposer"), "DossierComposer">(
      "dossier",
      "DossierComposer",
    ),
    briefing: lazyNamed<typeof import("../briefing/BriefingStudioView"), "BriefingStudioView">(
      "briefing",
      "BriefingStudioView",
    ),
    notebook: lazyNamed<typeof import("../notebook/NotebookStudio"), "NotebookStudio">(
      "notebook",
      "NotebookStudio",
    ),
    lineage: lazyNamed<typeof import("../lineage/LineageStudio"), "LineageStudio">(
      "lineage",
      "LineageStudio",
    ),
    dossier360: lazyNamed<typeof import("../dossier360/Dossier360Studio"), "Dossier360Studio">(
      "dossier360",
      "Dossier360Studio",
    ),
    pathfinding: lazyNamed<typeof import("../pathfinding/PathfindingStudio"), "PathfindingStudio">(
      "pathfinding",
      "PathfindingStudio",
    ),
    compare: lazyNamed<typeof import("../compare/CompareStudio"), "CompareStudio">(
      "compare",
      "CompareStudio",
    ),
    temporalReplay: lazyNamed<
      typeof import("../temporalReplay/TemporalReplayStudio"),
      "TemporalReplayStudio"
    >("temporalReplay", "TemporalReplayStudio"),
    health: lazyNamed<typeof import("../health/HealthStudio"), "HealthStudio">(
      "health",
      "HealthStudio",
    ),
    bulkTriage: lazyNamed<typeof import("../bulkTriage/BulkTriageStudio"), "BulkTriageStudio">(
      "bulkTriage",
      "BulkTriageStudio",
    ),
    relationships: lazyNamed<typeof import("../relationships/RelationshipStudio"), "RelationshipStudio">(
      "relationships",
      "RelationshipStudio",
    ),
    evidenceVault: lazyNamed<
      typeof import("../evidenceVault/EvidenceVaultStudio"),
      "EvidenceVaultStudio"
    >("evidenceVault", "EvidenceVaultStudio"),
    assertionConflicts: lazyNamed<
      typeof import("../assertionConflicts/AssertionConflictsStudio"),
      "AssertionConflictsStudio"
    >("assertionConflicts", "AssertionConflictsStudio"),
    releaseReadiness: lazyNamed<
      typeof import("../releaseReadiness/ReleaseReadinessStudio"),
      "ReleaseReadinessStudio"
    >("releaseReadiness", "ReleaseReadinessStudio"),
    redactionDiff: lazyNamed<
      typeof import("../redactionDiff/RedactionDiffStudio"),
      "RedactionDiffStudio"
    >("redactionDiff", "RedactionDiffStudio"),
    binaryAnalysis: lazyNamed<typeof import("../binary/BinaryStudio"), "BinaryStudio">(
      "binaryAnalysis",
      "BinaryStudio",
    ),
    caseCompare: lazyNamed<typeof import("../caseCompare/CaseCompareStudio"), "CaseCompareStudio">(
      "caseCompare",
      "CaseCompareStudio",
    ),
    achSensitivity: lazyNamed<
      typeof import("../achSensitivity/AchSensitivityStudio"),
      "AchSensitivityStudio"
    >("achSensitivity", "AchSensitivityStudio"),
    egoNetwork: lazyNamed<typeof import("../egoNetwork/EgoNetworkStudio"), "EgoNetworkStudio">(
      "egoNetwork",
      "EgoNetworkStudio",
    ),
    temporalAnomalies: lazyNamed<
      typeof import("../temporalAnomalies/TemporalAnomaliesStudio"),
      "TemporalAnomaliesStudio"
    >("temporalAnomalies", "TemporalAnomaliesStudio"),
    identifierCorrelation: lazyNamed<
      typeof import("../identifierCorrelation/IdentifierCorrelationStudio"),
      "IdentifierCorrelationStudio"
    >("identifierCorrelation", "IdentifierCorrelationStudio"),
    blindspotAnalysis: lazyNamed<
      typeof import("../blindspotAnalysis/BlindspotAnalysisStudio"),
      "BlindspotAnalysisStudio"
    >("blindspotAnalysis", "BlindspotAnalysisStudio"),
    blueprints: lazyNamed<typeof import("../blueprints/BlueprintsStudio"), "BlueprintsStudio">(
      "blueprints",
      "BlueprintsStudio",
    ),
    auditChain: lazyNamed<typeof import("../audit/AuditStudio"), "AuditStudio">(
      "auditChain",
      "AuditStudio",
    ),
    snapshots: lazyNamed<typeof import("../snapshots/SnapshotDeltaStudio"), "SnapshotDeltaStudio">(
      "snapshots",
      "SnapshotDeltaStudio",
    ),
    playbooks: lazyNamed<typeof import("../playbooks/PlaybookStudio"), "PlaybookStudio">(
      "playbooks",
      "PlaybookStudio",
    ),
    governance: lazyNamed<typeof import("../governance/GovernanceStudio"), "GovernanceStudio">(
      "governance",
      "GovernanceStudio",
    ),
    proposals: lazyNamed<typeof import("../proposals/ProposalStudio"), "ProposalStudio">(
      "proposals",
      "ProposalStudio",
    ),
    resolution: lazyNamed<typeof import("../resolution/ResolutionStudio"), "ResolutionStudio">(
      "resolution",
      "ResolutionStudio",
    ),
    audit: lazyNamed<typeof import("../../views/AuditView"), "AuditView">("audit", "AuditView"),
    stix: lazyNamed<typeof import("../stix/StixInteropStudio"), "StixInteropStudio">(
      "stix",
      "StixInteropStudio",
    ),
    cases: lazyNamed<typeof import("../cases/CaseArchiveStudio"), "CaseArchiveStudio">(
      "cases",
      "CaseArchiveStudio",
    ),
    views: lazyNamed<typeof import("../views/ViewsStudio"), "ViewsStudio">("views", "ViewsStudio"),
    collectors: lazyNamed<typeof import("../collectors/CollectorStudio"), "CollectorStudio">(
      "collectors",
      "CollectorStudio",
    ),
    connectors: lazyNamed<typeof import("../connectors/ConnectorsStudio"), "ConnectorsStudio">(
      "connectors",
      "ConnectorsStudio",
    ),
    pcap: lazyNamed<typeof import("../pcap/PcapStudio"), "PcapStudio">("pcap", "PcapStudio"),
    yara: lazyNamed<typeof import("../yara/YaraStudio"), "YaraStudio">("yara", "YaraStudio"),
    board: lazyNamed<typeof import("../board/BoardStudio"), "BoardStudio">("board", "BoardStudio"),
  };
}

export type LazyStudioMap = ReturnType<typeof createLazyStudios>;
