import { Suspense, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  AppView,
  AuditEntry,
  AuditVerifyReport,
  CaseEvent,
  Entity,
  Finding,
  GovernanceTab,
  Hypothesis,
  Investigation,
  InvestigationSummary,
  Marking,
  Proposal,
  Relationship,
  Source,
  GlobalSearchStudioHit,
} from "../../api/types";
import type { AuthoringKind, RelationshipPrefill } from "../authoring";
import type { OverlayFlags } from "../graph/state";
import type { MissionControlDeepLink } from "../operations/MissionControlView";
import { createLazyStudios } from "./lazyStudios";
import { VIEW_LABELS } from "./splitState";
import { StudioErrorBoundary } from "./StudioErrorBoundary";
import { StudioLoadingState } from "./StudioLoadingState";

export type CaseBundle = {
  entities: Entity[];
  relationships: Relationship[];
  sources: Source[];
  findings: Finding[];
  events: CaseEvent[];
  audit: AuditEntry[];
  hypothesesCount: number;
  hypotheses: Hypothesis[];
  proposals: Proposal[];
};

export type StudioCanvasProps = {
  view: AppView;
  client: ApiClient;
  cases: InvestigationSummary[];
  activeCaseId: string | null;
  investigation: Investigation | null;
  bundle: CaseBundle;
  verify: AuditVerifyReport | null;
  selectedEntityId: string | null;
  caseMarking: Marking;
  compact?: boolean;
  graphAsOf: string | null;
  asOf?: string;
  knownAt?: string;
  pathSourceId: string | null;
  pathTargetId: string | null;
  egoDiffRequest: { entityId: string } | null;
  searchAroundRequest: { entityId: string } | null;
  oqlHighlightRequest: { entityIds: string[] } | null;
  oqlPrefillQuery: string | null;
  oqlPrefillToken: number;
  externalOverlayToggle: keyof OverlayFlags | null;
  fitRequestToken: number;
  governanceTab: GovernanceTab;
  governanceTabToken: number;
  proposalReloadToken: number;
  loadError: string | null;
  onSelectEntity: (entityId: string | null) => void;
  onChangeView: (view: AppView) => void;
  onVerified: (report: AuditVerifyReport) => void;
  onActivateCase: (id: string) => void;
  onCasesChanged: () => void;
  onOpenMissionCase: (investigationId: string, link: MissionControlDeepLink) => void;
  onOpenGovernanceTab: (tab: GovernanceTab) => void;
  onNewCase: () => void;
  onPathSource: (id: string | null) => void;
  onPathTarget: (id: string | null) => void;
  onEgoDiffConsumed: () => void;
  onSearchAroundConsumed: () => void;
  onOqlHighlightConsumed: () => void;
  onExternalOverlayConsumed: () => void;
  onGraphAsOfConsumed: () => void;
  onSearchAround: (entityId: string) => void;
  onHighlightInGraph: (entityIds: string[]) => void;
  onInspectGraphAsOf: (iso: string) => void;
  onFitGraph: () => void;
  onAuthoring: (kind: AuthoringKind, prefill?: RelationshipPrefill | null) => void;
  onOqlPrefill: (query: string) => void;
  onRefreshCase: () => void;
  onEgoDiff: (entityId: string) => void;
  onFindPaths: (entityId: string) => void;
  onOpenDossier360: (entityId: string) => void;
  onOpenCompare: (entityId: string) => void;
  onRunPathfinderPair: (leftId: string, rightId: string) => void;
  compareSeedIds: string[];
  compareSeedToken: number;
  compareEntityIds: string[];
  onPersistCompareEntityIds: (entityIds: string[]) => void;
  onOpenSearchHit: (hit: GlobalSearchStudioHit) => void;
  onStartWorkflow: (workflowId: string) => void;
};

export function StudioCanvas(props: StudioCanvasProps) {
  const {
    view,
    client,
    cases,
    activeCaseId,
    investigation,
    bundle,
    verify,
    selectedEntityId,
    caseMarking,
    compact = false,
    graphAsOf,
    loadError,
  } = props;
  const [retryToken, setRetryToken] = useState(0);
  const studios = useMemo(() => createLazyStudios(), [retryToken]);
  const OverviewView = studios.workspace;
  const MissionControlView = studios.mission;
  const PortfolioStudio = studios.portfolio;
  const GlobalSearchStudio = studios.globalSearch;
  const OntologyView = studios.ontology;
  const CaseTimelineStudio = studios.timeline;
  const GraphWorkbench = studios.graph;
  const GeoMapStudio = studios.map;
  const TriadWorkspace = studios.triad;
  const AchCorroborationStudio = studios.ach;
  const OqlStudio = studios.oql;
  const QueryBuilderStudio = studios.queryBuilder;
  const IntelWorkbench = studios.intel;
  const DossierComposer = studios.dossier;
  const BriefingStudioView = studios.briefing;
  const NotebookStudio = studios.notebook;
  const LineageStudio = studios.lineage;
  const Dossier360Studio = studios.dossier360;
  const PathfindingStudio = studios.pathfinding;
  const CompareStudio = studios.compare;
  const TemporalReplayStudio = studios.temporalReplay;
  const HealthStudio = studios.health;
  const BulkTriageStudio = studios.bulkTriage;
  const RelationshipStudio = studios.relationships;
  const EvidenceVaultStudio = studios.evidenceVault;
  const AssertionConflictsStudio = studios.assertionConflicts;
  const ReleaseReadinessStudio = studios.releaseReadiness;
  const RedactionDiffStudio = studios.redactionDiff;
  const BinaryStudio = studios.binaryAnalysis;
  const CaseCompareStudio = studios.caseCompare;
  const AchSensitivityStudio = studios.achSensitivity;
  const EgoNetworkStudio = studios.egoNetwork;
  const TemporalAnomaliesStudio = studios.temporalAnomalies;
  const IdentifierCorrelationStudio = studios.identifierCorrelation;
  const BlindspotAnalysisStudio = studios.blindspotAnalysis;
  const BlueprintsStudio = studios.blueprints;
  const AuditStudio = studios.auditChain;
  const SnapshotDeltaStudio = studios.snapshots;
  const PlaybookStudio = studios.playbooks;
  const GovernanceStudio = studios.governance;
  const ProposalStudio = studios.proposals;
  const ResolutionStudio = studios.resolution;
  const AuditView = studios.audit;
  const StixInteropStudio = studios.stix;
  const CaseArchiveStudio = studios.cases;
  const ViewsStudio = studios.views;
  const CollectorStudio = studios.collectors;
  const ConnectorsStudio = studios.connectors;
  const PcapStudio = studios.pcap;
  const YaraStudio = studios.yara;
  const BoardStudio = studios.board;

  return (
    <>
      {loadError && (
        <div
          className="border-b px-4 py-2 text-[12px]"
          style={{ borderColor: "var(--border)", color: "var(--danger)" }}
        >
          {loadError}
        </div>
      )}
      {!investigation && view !== "mission" && view !== "cases" && view !== "collectors" && view !== "connectors" && view !== "portfolio" && view !== "blueprints" && view !== "globalSearch" && (
        <div
          className="flex h-full flex-col items-center justify-center gap-3 text-[12px]"
          style={{ color: "var(--text-muted)" }}
        >
          <div>No investigations found.</div>
          <button
            type="button"
            className="rounded-[3px] border px-3 py-1.5"
            style={{ borderColor: "var(--accent)", color: "var(--accent-text)" }}
            onClick={props.onNewCase}
            data-testid="empty-new-case"
          >
            + New Case
          </button>
        </div>
      )}
      <StudioErrorBoundary
        studioLabel={VIEW_LABELS[view]}
        resetKey={`${view}:${retryToken}`}
        onRetry={() => setRetryToken((value) => value + 1)}
      >
        <Suspense fallback={<StudioLoadingState label={VIEW_LABELS[view]} />}>
          {view === "mission" && (
            <MissionControlView client={client} onOpenCase={props.onOpenMissionCase} />
          )}
          {view === "globalSearch" && (
            <GlobalSearchStudio
              client={client}
              cases={cases}
              caseMarking={caseMarking}
              onOpenHit={props.onOpenSearchHit}
            />
          )}
          {view === "portfolio" && (
            <PortfolioStudio
              client={client}
              maxMarking={caseMarking}
              onOpenCase={(caseId) => {
                props.onActivateCase(caseId);
                props.onChangeView("workspace");
              }}
              onTriageAlerts={(caseId) => {
                props.onActivateCase(caseId);
                props.onOpenGovernanceTab("watchlists");
              }}
              onReviewProposals={(caseId) => {
                props.onActivateCase(caseId);
                props.onChangeView("proposals");
              }}
              onOpenBridgeMatrix={(caseId) => {
                if (caseId) {
                  props.onActivateCase(caseId);
                }
                props.onChangeView("intel");
              }}
              onFocusHotspot={(caseId, _kind, _value) => {
                if (caseId) {
                  props.onActivateCase(caseId);
                }
                props.onChangeView("ontology");
              }}
            />
          )}
          {view === "blueprints" && (
            <BlueprintsStudio
              client={client}
              caseId={investigation?.id ?? null}
              caseMarking={caseMarking}
              onRefreshCase={props.onRefreshCase}
              onOpenSchemas={() => props.onOpenGovernanceTab("schema")}
              onOpenWatchlists={() => props.onOpenGovernanceTab("watchlists")}
              onOpenViews={() => props.onChangeView("views")}
              onOpenAch={() => props.onChangeView("ach")}
            />
          )}
          {view === "collectors" && (
            <CollectorStudio
              client={client}
              caseId={investigation?.id ?? null}
              caseMarking={investigation ? caseMarking : undefined}
              onOpenPlaybooks={() => props.onChangeView("playbooks")}
            />
          )}
          {view === "connectors" && (
            <ConnectorsStudio
              client={client}
              caseId={investigation?.id ?? null}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              onOpenReview={() => props.onChangeView("proposals")}
            />
          )}
          {view === "cases" && (
            <CaseArchiveStudio
              client={client}
              cases={cases}
              activeCaseId={activeCaseId}
              caseMarking={investigation ? caseMarking : undefined}
              onActivateCase={props.onActivateCase}
              onCasesChanged={props.onCasesChanged}
            />
          )}
          {investigation && view === "workspace" && (
            <OverviewView
              client={client}
              investigation={investigation}
              entities={bundle.entities}
              relationships={bundle.relationships}
              sourcesCount={bundle.sources.length}
              findings={bundle.findings}
              eventsCount={bundle.events.length}
              hypothesesCount={bundle.hypothesesCount}
              hypotheses={bundle.hypotheses}
              proposals={bundle.proposals}
              audit={bundle.audit}
              verify={verify}
              onVerified={props.onVerified}
              onOpenOntology={() => props.onChangeView("ontology")}
              onOpenAudit={() => props.onChangeView("audit")}
              onStartWorkflow={props.onStartWorkflow}
              onOpenStudio={props.onChangeView}
            />
          )}
          {investigation && view === "ontology" && (
            <OntologyView
              client={client}
              caseId={investigation.id}
              entities={bundle.entities}
              relationships={bundle.relationships}
              sources={bundle.sources}
              findings={bundle.findings}
              events={bundle.events}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
            />
          )}
          {investigation && view === "timeline" && (
            <CaseTimelineStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
              onHighlightInGraph={props.onHighlightInGraph}
              onInspectGraphAsOf={props.onInspectGraphAsOf}
            />
          )}
          {investigation && view === "audit" && (
            <AuditView
              entries={bundle.audit}
              verify={verify}
              onVerify={async () => {
                const report = await client.verifyAudit(investigation.id);
                props.onVerified(report);
              }}
            />
          )}
          {investigation && view === "auditChain" && (
            <AuditStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
            />
          )}
          {investigation && view === "graph" && (
            <GraphWorkbench
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              entities={bundle.entities}
              relationships={bundle.relationships}
              events={bundle.events}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              pathSourceId={props.pathSourceId}
              pathTargetId={props.pathTargetId}
              onPathSource={props.onPathSource}
              onPathTarget={props.onPathTarget}
              egoDiffRequest={props.egoDiffRequest}
              onEgoDiffRequestConsumed={props.onEgoDiffConsumed}
              searchAroundRequest={props.searchAroundRequest}
              onSearchAroundRequestConsumed={props.onSearchAroundConsumed}
              oqlHighlightRequest={props.oqlHighlightRequest}
              onOqlHighlightRequestConsumed={props.onOqlHighlightConsumed}
              externalOverlayToggle={props.externalOverlayToggle}
              onExternalOverlayToggleConsumed={props.onExternalOverlayConsumed}
              fitRequestToken={props.fitRequestToken}
              initialAsOf={graphAsOf}
              onInitialAsOfConsumed={props.onGraphAsOfConsumed}
              compact={compact}
              onAddEntity={() => props.onAuthoring("entity")}
              onAddRelationship={() => props.onAuthoring("relationship", null)}
              onAuthorSuggestedLink={(request) => {
                props.onAuthoring("relationship", {
                  fromId: request.fromId,
                  toId: request.toId,
                  provenance: request.provenance,
                });
              }}
              onOpenObjectExplorer={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("ontology");
              }}
              onOpenTimeline={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("timeline");
              }}
            />
          )}
          {investigation && view === "map" && (
            <GeoMapStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              selectedEntityId={selectedEntityId}
              onOpenInspector={(entityId) => {
                props.onSelectEntity(entityId);
              }}
              onFocusInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
            />
          )}
          {investigation && view === "triad" && (
            <TriadWorkspace
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              entities={bundle.entities}
              relationships={bundle.relationships}
              events={bundle.events}
              findings={bundle.findings}
              sources={bundle.sources}
              onSelectEntity={props.onSelectEntity}
              onExpandView={(next) => {
                props.onChangeView(next);
                if (next === "graph" && selectedEntityId) {
                  props.onSearchAround(selectedEntityId);
                  props.onFitGraph();
                }
              }}
            />
          )}
          {investigation && view === "ach" && (
            <AchCorroborationStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              entities={bundle.entities}
              sources={bundle.sources}
              findings={bundle.findings}
              events={bundle.events}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
            />
          )}
          {investigation && view === "queryBuilder" && (
            <QueryBuilderStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
              onOpenInOql={(query) => {
                props.onOqlPrefill(query);
                props.onChangeView("oql");
              }}
            />
          )}
          {investigation && view === "oql" && (
            <OqlStudio
              client={client}
              caseId={investigation.id}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              initialQuery={props.oqlPrefillQuery}
              initialQueryToken={props.oqlPrefillToken}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
              onHighlightInGraph={props.onHighlightInGraph}
            />
          )}
          {investigation && view === "intel" && (
            <IntelWorkbench
              client={client}
              caseId={investigation.id}
              entities={bundle.entities}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onJumpToEntity={({ investigationId, entityId }) => {
                props.onActivateCase(investigationId);
                props.onSelectEntity(entityId);
                props.onChangeView("ontology");
              }}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
              onHighlightInGraph={props.onHighlightInGraph}
              onOpenHypotheses={() => props.onChangeView("ach")}
            />
          )}
          {investigation && view === "dossier" && (
            <DossierComposer
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              caseUpdatedAt={investigation.updated_at}
              entities={bundle.entities}
              findings={bundle.findings}
              events={bundle.events}
              sources={bundle.sources}
              verify={verify}
              onSelectEntity={props.onSelectEntity}
            />
          )}
          {investigation && view === "briefing" && (
            <BriefingStudioView
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              entities={bundle.entities}
              onSelectEntity={props.onSelectEntity}
            />
          )}
          {investigation && view === "dossier360" && (
            <Dossier360Studio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
              onOpenLineage={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("lineage");
              }}
              onFindPaths={(entityId) => {
                props.onFindPaths(entityId);
              }}
              onOpenCompare={(entityId) => {
                props.onOpenCompare(entityId);
              }}
            />
          )}
          {investigation && view === "compare" && (
            <CompareStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              relationships={bundle.relationships}
              selectedEntityId={selectedEntityId}
              seedEntityIds={props.compareSeedIds}
              seedToken={props.compareSeedToken}
              persistedEntityIds={props.compareEntityIds}
              onPersistEntityIds={props.onPersistCompareEntityIds}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onRunPathfinder={props.onRunPathfinderPair}
            />
          )}
          {investigation && view === "temporalReplay" && (
            <TemporalReplayStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
            />
          )}
          {investigation && view === "health" && (
            <HealthStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenStudio={props.onChangeView}
            />
          )}
          {investigation && view === "bulkTriage" && (
            <BulkTriageStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenStudio={props.onChangeView}
              onRefreshCase={props.onRefreshCase}
            />
          )}
          {investigation && view === "relationships" && (
            <RelationshipStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenPathfinder={props.onRunPathfinderPair}
            />
          )}
          {investigation && view === "evidenceVault" && (
            <EvidenceVaultStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenLineage={() => props.onChangeView("lineage")}
            />
          )}
          {investigation && view === "releaseReadiness" && (
            <ReleaseReadinessStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              onOpenStudio={props.onChangeView}
              onOpenGovernanceTab={props.onOpenGovernanceTab}
            />
          )}
          {investigation && view === "redactionDiff" && (
            <RedactionDiffStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onOpenStudio={props.onChangeView}
            />
          )}
          {investigation && view === "binaryAnalysis" && (
            <BinaryStudio client={client} caseId={investigation.id} caseMarking={caseMarking} />
          )}
          {investigation && view === "pcap" && (
            <PcapStudio client={client} caseId={investigation.id} caseMarking={caseMarking} />
          )}
          {investigation && view === "yara" && (
            <YaraStudio client={client} caseId={investigation.id} caseMarking={caseMarking} />
          )}
          {investigation && view === "board" && (
            <BoardStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
            />
          )}
          {investigation && view === "achSensitivity" && (
            <AchSensitivityStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onOpenStudio={props.onChangeView}
            />
          )}
          {investigation && view === "caseCompare" && (
            <CaseCompareStudio
              client={client}
              caseId={investigation.id}
              cases={cases}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
              }}
              onOpenBridge={() => props.onChangeView("intel")}
            />
          )}
          {investigation && view === "assertionConflicts" && (
            <AssertionConflictsStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenEvidenceVault={() => props.onChangeView("evidenceVault")}
              onOpenGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
              }}
              onRefreshCase={props.onRefreshCase}
            />
          )}
          {investigation && view === "temporalAnomalies" && (
            <TemporalAnomaliesStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenEgoNetwork={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("egoNetwork");
              }}
              onOpenTimeline={() => props.onChangeView("timeline")}
              onOpenTemporalReplay={() => props.onChangeView("temporalReplay")}
            />
          )}
          {investigation && view === "blindspotAnalysis" && (
            <BlindspotAnalysisStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onOpenStudio={props.onChangeView}
            />
          )}
          {investigation && view === "identifierCorrelation" && (
            <IdentifierCorrelationStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenResolution={() => props.onChangeView("resolution")}
              onOpenDossier360={props.onOpenDossier360}
              onOpenEgoNetwork={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("egoNetwork");
              }}
              onOpenGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
            />
          )}
          {investigation && view === "egoNetwork" && (
            <EgoNetworkStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              relationships={bundle.relationships}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onFindPaths={props.onFindPaths}
              onOpenGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
            />
          )}
          {investigation && view === "pathfinding" && (
            <PathfindingStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              selectedEntityId={selectedEntityId}
              pathSourceId={props.pathSourceId}
              pathTargetId={props.pathTargetId}
              onSelectEntity={props.onSelectEntity}
              onOpenDossier360={props.onOpenDossier360}
              onPathSource={props.onPathSource}
              onPathTarget={props.onPathTarget}
            />
          )}
          {investigation && view === "lineage" && (
            <LineageStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
              onOpenObjectExplorer={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("ontology");
              }}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
            />
          )}
          {investigation && view === "notebook" && (
            <NotebookStudio
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              asOf={props.asOf ?? ""}
              knownAt={props.knownAt ?? ""}
              entities={bundle.entities}
              relationships={bundle.relationships}
              findings={bundle.findings}
              sources={bundle.sources}
              selectedEntityId={selectedEntityId}
              onSelectEntity={props.onSelectEntity}
            />
          )}
          {investigation && view === "snapshots" && (
            <SnapshotDeltaStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
            />
          )}
          {investigation && view === "playbooks" && (
            <PlaybookStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              entities={bundle.entities}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
            />
          )}
          {investigation && view === "resolution" && (
            <ResolutionStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
              onOpenMergeLedger={() => props.onOpenGovernanceTab("merges")}
            />
          )}
          {investigation && view === "proposals" && (
            <ProposalStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              refreshToken={props.proposalReloadToken}
              onChanged={props.onRefreshCase}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
            />
          )}
          {investigation && view === "views" && (
            <ViewsStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
                props.onFitGraph();
              }}
              onHighlightInGraph={props.onHighlightInGraph}
              onOpenInOql={(query) => {
                props.onOqlPrefill(query);
                props.onChangeView("oql");
              }}
              onOpenTimeline={() => props.onChangeView("timeline")}
            />
          )}
          {investigation && view === "stix" && (
            <StixInteropStudio
              client={client}
              caseId={investigation.id}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              onOpenInGraph={(entityId) => {
                props.onSelectEntity(entityId);
                props.onChangeView("graph");
                props.onSearchAround(entityId);
              }}
            />
          )}
          {investigation && view === "governance" && (
            <GovernanceStudio
              client={client}
              caseId={investigation.id}
              caseName={investigation.name}
              caseMarking={caseMarking}
              onSelectEntity={props.onSelectEntity}
              initialTab={props.governanceTab}
              tabRequestToken={props.governanceTabToken}
            />
          )}
        </Suspense>
      </StudioErrorBoundary>
    </>
  );
}
