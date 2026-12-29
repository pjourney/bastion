import type { AppView } from "../../api/types";
import { APP_VIEWS, VIEW_LABELS } from "../workbench/splitState";

/** Studio destinations reuse the existing AppView union — no second registry. */
export type StudioId = AppView;

export const CORE_HUB_IDS = [
  "overview",
  "investigate",
  "mapGraph",
  "analyze",
  "collect",
  "briefRelease",
] as const;

export type CoreHubId = (typeof CORE_HUB_IDS)[number];

export type WorkflowCategory =
  | "triage"
  | "identity"
  | "infrastructure"
  | "analysis"
  | "release"
  | "crossCase";

export type WorkflowStep = {
  id: string;
  title: string;
  instruction: string;
  studioId: StudioId;
  optional?: boolean;
};

export type GuidedWorkflow = {
  id: string;
  title: string;
  goal: string;
  whenToUse: string;
  category: WorkflowCategory;
  keywords: string[];
  steps: WorkflowStep[];
};

export type StudioIntent = {
  summary: string;
  whenToUse: string;
  keywords: string[];
  coreHub: CoreHubId;
};

export type IntentSearchHit =
  | {
      kind: "workflow";
      id: string;
      title: string;
      whenToUse: string;
      score: number;
      workflow: GuidedWorkflow;
    }
  | {
      kind: "studio";
      id: StudioId;
      title: string;
      whenToUse: string;
      score: number;
      studioId: StudioId;
    };

export const GUIDED_WORKFLOWS: readonly GuidedWorkflow[] = [
  {
    id: "triage-new-target",
    title: "Triage a New Target",
    goal: "Stand up a new target, inspect the identity, map the surrounding picture, and brief what you know.",
    whenToUse: "Use when a new domain, person, or organization just landed and you need a first-pass picture.",
    category: "triage",
    keywords: ["triage", "new target", "intake", "first look", "onboard", "collect"],
    steps: [
      {
        id: "collect",
        title: "Collect",
        instruction: "Run or review passive collection so the case has fresh evidence for this target.",
        studioId: "playbooks",
      },
      {
        id: "dossier",
        title: "Dossier 360",
        instruction: "Open the target identity, reliability, and linked evidence before drawing conclusions.",
        studioId: "dossier360",
      },
      {
        id: "triad",
        title: "Map & Graph",
        instruction: "Walk Graph, Map, and Timeline together to see how the target sits in space and time.",
        studioId: "triad",
      },
      {
        id: "brief",
        title: "Brief",
        instruction: "Write the first briefing from the facts you just confirmed.",
        studioId: "briefing",
      },
    ],
  },
  {
    id: "resolve-duplicate-identities",
    title: "Resolve Duplicate Identities",
    goal: "Find duplicate records, confirm they are the same identity, and inspect the merged neighborhood.",
    whenToUse: "Use when two records look like the same person, domain, or organization and you need a clean identity.",
    category: "identity",
    keywords: ["duplicates", "merge", "same as", "identity", "resolution", "dedupe"],
    steps: [
      {
        id: "resolution",
        title: "Entity Resolution",
        instruction: "Review duplicate candidates, scores, and merge impact before confirming any identity.",
        studioId: "resolution",
      },
      {
        id: "dossier",
        title: "Dossier 360",
        instruction: "Inspect the surviving identity, aliases, and evidence after the resolution decision.",
        studioId: "dossier360",
      },
      {
        id: "graph",
        title: "Graph",
        instruction: "Confirm the neighborhood still makes sense once duplicate records are resolved.",
        studioId: "graph",
      },
    ],
  },
  {
    id: "trace-infrastructure-links",
    title: "Trace Infrastructure & Links",
    goal: "Find shared infrastructure, walk the graph, place activity in time, and record findings.",
    whenToUse: "Use when you need to follow domains, IPs, and shared hosting from one case into the wider picture.",
    category: "infrastructure",
    keywords: ["shared infra", "infrastructure", "links", "trace", "hosting", "pivot"],
    steps: [
      {
        id: "search",
        title: "Cross-Case Search",
        instruction: "Search every visible case for the indicator, host, or organization you are tracing.",
        studioId: "globalSearch",
      },
      {
        id: "graph",
        title: "Graph",
        instruction: "Walk neighbors, bridges, and shared infrastructure around the selected entity.",
        studioId: "graph",
      },
      {
        id: "timeline",
        title: "Timeline",
        instruction: "Place the linked activity on the case timeline so sequence and bursts are visible.",
        studioId: "timeline",
      },
      {
        id: "findings",
        title: "Findings",
        instruction: "Record the infrastructure finding with the sources that support it.",
        studioId: "dossier",
      },
    ],
  },
  {
    id: "test-hypotheses-gaps",
    title: "Test Hypotheses & Check Gaps",
    goal: "Find coverage gaps, score competing hypotheses, resolve contradictions, and capture findings.",
    whenToUse: "Use when a theory needs to be tested against missing collection, ACH scores, and conflicting claims.",
    category: "analysis",
    keywords: ["gaps", "hypotheses", "ach", "contradictions", "blind spots", "coverage"],
    steps: [
      {
        id: "gaps",
        title: "Blind Spots",
        instruction: "Review coverage gaps and stale collection before you trust a hypothesis.",
        studioId: "blindspotAnalysis",
      },
      {
        id: "ach",
        title: "ACH Matrix",
        instruction: "Score competing hypotheses against the evidence and note diagnostic rows.",
        studioId: "ach",
      },
      {
        id: "contradictions",
        title: "Contradictions",
        instruction: "Inspect conflicting property assertions that could undermine the leading hypothesis.",
        studioId: "assertionConflicts",
      },
      {
        id: "findings",
        title: "Findings",
        instruction: "Write the finding that survives the hypothesis test and the contradiction review.",
        studioId: "dossier",
      },
    ],
  },
  {
    id: "scrub-tlp-release-brief",
    title: "Scrub TLP & Release a Brief",
    goal: "Check remaining gaps, pass the release gate, write the brief, and archive the case package.",
    whenToUse: "Use when a brief is ready to leave the team and TLP, redaction, and archive steps still need a pass.",
    category: "release",
    keywords: ["scrub", "tlp", "release", "export", "brief", "redact"],
    steps: [
      {
        id: "gaps",
        title: "Blind Spots",
        instruction: "Confirm remaining collection gaps will not surprise a reader of the released brief.",
        studioId: "blindspotAnalysis",
      },
      {
        id: "gate",
        title: "Release Gate",
        instruction: "Check TLP ceiling, redaction impact, and the eight readiness gates before release.",
        studioId: "releaseReadiness",
      },
      {
        id: "brief",
        title: "Briefing",
        instruction: "Produce the brief that matches the approved TLP ceiling.",
        studioId: "briefing",
      },
      {
        id: "archive",
        title: "Case Archive",
        instruction: "Export or archive the case package once the brief is ready to leave.",
        studioId: "cases",
      },
    ],
  },
  {
    id: "cross-case-investigation-sweep",
    title: "Cross-Case Investigation Sweep",
    goal: "Search across cases, inspect shared links, and return to Mission Control with the overlap picture.",
    whenToUse: "Use when an indicator may already live in another case and you need the store-wide overlap.",
    category: "crossCase",
    keywords: ["cross-case", "sweep", "shared infra", "overlap", "portfolio", "links"],
    steps: [
      {
        id: "search",
        title: "Cross-Case Search",
        instruction: "Search every visible case for the indicator or name that started this sweep.",
        studioId: "globalSearch",
      },
      {
        id: "links",
        title: "Cross-Case Links",
        instruction: "Open the cross-case pivot and bridge matrix to see shared infrastructure.",
        studioId: "intel",
      },
      {
        id: "mission",
        title: "Mission Control",
        instruction: "Return to the multi-case operations view and decide which case needs attention next.",
        studioId: "mission",
      },
    ],
  },
];

/** Compile-time exhaustive map: every studio has a plain-English intent. */
export const STUDIO_INTENTS: Record<StudioId, StudioIntent> = {
  workspace: {
    summary: "Case home with counts, recent activity, and next actions.",
    whenToUse: "Use when you need the current case at a glance before picking a specialist studio.",
    keywords: ["overview", "home", "workspace", "case home"],
    coreHub: "overview",
  },
  mission: {
    summary: "Multi-case operations portfolio and attention queue.",
    whenToUse: "Use when you need to see which cases need attention across the store.",
    keywords: ["mission control", "operations", "portfolio", "attention"],
    coreHub: "overview",
  },
  portfolio: {
    summary: "Store-wide case matrix, overlap heatmap, and TLP posture.",
    whenToUse: "Use when you need a sortable matrix of every visible case and shared-entity hotspots.",
    keywords: ["portfolio", "matrix", "overlap", "cases"],
    coreHub: "overview",
  },
  globalSearch: {
    summary: "Search entities, findings, sources, and notes across visible cases.",
    whenToUse: "Use when an indicator may live in this case or another visible investigation.",
    keywords: ["search", "cross-case", "find", "sweep", "indicator"],
    coreHub: "investigate",
  },
  cases: {
    summary: "Case portfolio, archive export, and dry-run import.",
    whenToUse: "Use when you need to export, archive, or import a case package.",
    keywords: ["export", "archive", "import", "case package"],
    coreHub: "briefRelease",
  },
  views: {
    summary: "Saved views, graph lenses, and workspace bookmarks.",
    whenToUse: "Use when you want to reopen a saved analytical lens or bookmark.",
    keywords: ["saved views", "bookmark", "lens"],
    coreHub: "overview",
  },
  ontology: {
    summary: "Object explorer for entities, properties, and neighborhood.",
    whenToUse: "Use when you need to browse objects in the current case and inspect one record.",
    keywords: ["ontology", "objects", "entities", "explorer"],
    coreHub: "investigate",
  },
  triad: {
    summary: "Synchronized Graph, Map, and Timeline workspace.",
    whenToUse: "Use when you need Graph, Map, and Timeline locked to the same selection.",
    keywords: ["triad", "map", "graph", "timeline", "synchronized"],
    coreHub: "mapGraph",
  },
  dossier360: {
    summary: "Full identity view: reliability, links, evidence, and cross-case hits.",
    whenToUse: "Use when you need to know who owns an identity and what evidence supports it.",
    keywords: ["who owns", "dossier", "identity", "360", "reliability"],
    coreHub: "investigate",
  },
  dossier: {
    summary: "Compose findings, cite sources, and review case claims.",
    whenToUse: "Use when you need to write or review findings that cite collected sources.",
    keywords: ["findings", "claims", "dossier", "cite"],
    coreHub: "investigate",
  },
  compare: {
    summary: "Side-by-side comparison of two to four entities.",
    whenToUse: "Use when you need to diff properties, neighbors, and evidence across selected entities.",
    keywords: ["compare", "diff", "side by side"],
    coreHub: "investigate",
  },
  identifierCorrelation: {
    summary: "Alias, handle, and identifier collision review.",
    whenToUse: "Use when emails, handles, or hashes may belong to the same identity.",
    keywords: ["identifiers", "aliases", "handles", "collisions"],
    coreHub: "investigate",
  },
  resolution: {
    summary: "Duplicate candidates, merge preview, and not-same registry.",
    whenToUse: "Use when two records look like duplicates and you need a scored merge review.",
    keywords: ["duplicates", "merge", "resolution", "same as", "dedupe"],
    coreHub: "investigate",
  },
  bulkTriage: {
    summary: "Batch marking, tags, and notes with a dry-run diff.",
    whenToUse: "Use when many entities need the same audited marking or tag change.",
    keywords: ["bulk", "triage", "batch", "marking"],
    coreHub: "investigate",
  },
  assertionConflicts: {
    summary: "Conflicting property assertions and advisory winners.",
    whenToUse: "Use when two sources disagree on a property and you need to resolve the contradiction.",
    keywords: ["contradictions", "assertions", "conflicts", "properties"],
    coreHub: "analyze",
  },
  graph: {
    summary: "Interactive link graph with search-around and overlays.",
    whenToUse: "Use when you need to walk neighbors, bridges, and communities around a selected entity.",
    keywords: ["graph", "links", "neighbors", "network"],
    coreHub: "mapGraph",
  },
  map: {
    summary: "Offline geo map, clusters, and infrastructure layers.",
    whenToUse: "Use when locations, co-location, or country and ASN infrastructure matter.",
    keywords: ["map", "geo", "location", "cluster"],
    coreHub: "mapGraph",
  },
  pathfinding: {
    summary: "K-shortest paths and chokepoints between two entities.",
    whenToUse: "Use when you need the routes and bridge nodes that connect two identities.",
    keywords: ["path", "pathfinder", "route", "chokepoint"],
    coreHub: "mapGraph",
  },
  egoNetwork: {
    summary: "N-hop ego subgraph around a seed entity.",
    whenToUse: "Use when you need a focused neighborhood without the full case graph.",
    keywords: ["ego", "neighborhood", "hops", "subgraph"],
    coreHub: "mapGraph",
  },
  relationships: {
    summary: "Relationship matrix ranked by corroboration and confidence.",
    whenToUse: "Use when you need to inspect link kinds, AI-only edges, and weak corroboration.",
    keywords: ["relationships", "links", "edges", "matrix"],
    coreHub: "mapGraph",
  },
  intel: {
    summary: "Cross-case pivot, bridge matrix, and pattern-of-life.",
    whenToUse: "Use when you need shared infrastructure and cross-case links for a selected entity.",
    keywords: ["shared infra", "cross-case links", "pivot", "bridge", "pattern of life"],
    coreHub: "mapGraph",
  },
  timeline: {
    summary: "Case activity timeline and forensic event list.",
    whenToUse: "Use when sequence, bursts, and first-seen times matter more than the graph layout.",
    keywords: ["timeline", "events", "when", "activity"],
    coreHub: "mapGraph",
  },
  temporalReplay: {
    summary: "Scrub graph evolution across bi-temporal keyframes.",
    whenToUse: "Use when you need to replay how entities and links appeared over time.",
    keywords: ["replay", "history", "keyframes", "evolution"],
    coreHub: "mapGraph",
  },
  temporalAnomalies: {
    summary: "Activity bursts, dormancy drops, and co-occurrence spikes.",
    whenToUse: "Use when you need unusual timing rather than a full timeline read.",
    keywords: ["anomalies", "burst", "spike", "dormancy"],
    coreHub: "mapGraph",
  },
  snapshots: {
    summary: "Delta between two case snapshots.",
    whenToUse: "Use when you need what changed between two saved case snapshots.",
    keywords: ["snapshot", "delta", "diff", "changed"],
    coreHub: "mapGraph",
  },
  ach: {
    summary: "Analysis of competing hypotheses matrix.",
    whenToUse: "Use when you need to score competing theories against diagnostic evidence.",
    keywords: ["ach", "hypotheses", "competing", "heuer"],
    coreHub: "analyze",
  },
  achSensitivity: {
    summary: "ACH robustness, stress tests, and what-if simulation.",
    whenToUse: "Use when you need to know whether the leading hypothesis survives evidence shocks.",
    keywords: ["sensitivity", "what-if", "robust", "ach sim"],
    coreHub: "analyze",
  },
  oql: {
    summary: "Interactive ontology query with live graph highlight.",
    whenToUse: "Use when you already know the OQL you want to run against the case.",
    keywords: ["oql", "query", "ontology query"],
    coreHub: "analyze",
  },
  queryBuilder: {
    summary: "Visual ontology query builder without writing OQL.",
    whenToUse: "Use when you want to compose a multi-facet query from chips instead of OQL text.",
    keywords: ["query builder", "facets", "visual query"],
    coreHub: "analyze",
  },
  briefing: {
    summary: "Write and preview the case briefing.",
    whenToUse: "Use when you need to turn confirmed facts into a readable brief.",
    keywords: ["brief", "briefing", "report", "writeup"],
    coreHub: "briefRelease",
  },
  notebook: {
    summary: "Investigator notebook with live citations.",
    whenToUse: "Use when you need a working narrative with entity and evidence citations.",
    keywords: ["notebook", "notes", "narrative", "citations"],
    coreHub: "analyze",
  },
  lineage: {
    summary: "Source-to-evidence-to-claim lineage and reliability.",
    whenToUse: "Use when you need to trace a claim back to collectors, sources, and NATO grades.",
    keywords: ["lineage", "provenance", "reliability", "nato"],
    coreHub: "analyze",
  },
  pcap: {
    summary: "Offline PCAP and PCAPNG packet list, protocol tree, and hex dump.",
    whenToUse: "Use when a capture file needs passive dissection, display filters, or EXT IOC promotion.",
    keywords: ["pcap", "pcapng", "packets", "dns", "tls", "http", "beacon"],
    coreHub: "analyze",
  },
  yara: {
    summary: "Offline YARA-style signature hunting over untrusted artifacts.",
    whenToUse: "Use when a file needs passive string, hex, or regex matching and confirmed EXT IOC promotion.",
    keywords: ["yara", "signatures", "malware", "hex", "ioc", "scan"],
    coreHub: "analyze",
  },
  releaseReadiness: {
    summary: "Pre-release TLP gate, redaction impact, and readiness score.",
    whenToUse: "Use when a brief is about to leave and TLP, redaction, and release gates must pass.",
    keywords: ["tlp", "release", "scrub", "redact", "gate"],
    coreHub: "briefRelease",
  },
  redactionDiff: {
    summary: "Preview what a TLP downgrade keeps, withholds, prunes, or scrubs.",
    whenToUse: "Use when you need to inspect redaction impact before releasing at a lower TLP.",
    keywords: ["redaction", "tlp", "scrub", "downgrade", "release diff"],
    coreHub: "briefRelease",
  },
  binaryAnalysis: {
    summary: "Offline static binary triage: headers, entropy, imports, strings, disassembly, and CFG.",
    whenToUse: "Use when you need to inspect an ELF, PE, or Mach-O artifact without executing it.",
    keywords: ["binary", "disassembly", "cfg", "imports", "ioc", "entropy"],
    coreHub: "analyze",
  },
  blindspotAnalysis: {
    summary: "Coverage gaps, stale collection, and analytical resilience.",
    whenToUse: "Use when you need to find collection gaps before trusting a conclusion.",
    keywords: ["gaps", "blind spots", "coverage", "stale"],
    coreHub: "analyze",
  },
  health: {
    summary: "Ontology hygiene, coverage, and quality scorecard.",
    whenToUse: "Use when you need a health check of missing links, orphans, and weak coverage.",
    keywords: ["health", "quality", "hygiene", "coverage"],
    coreHub: "analyze",
  },
  evidenceVault: {
    summary: "Forensic artifact explorer with hashes and NATO grades.",
    whenToUse: "Use when you need to inspect sources as hashed artifacts and custody records.",
    keywords: ["evidence", "vault", "artifacts", "hash", "custody"],
    coreHub: "collect",
  },
  audit: {
    summary: "Case audit log of analyst and system actions.",
    whenToUse: "Use when you need the chronological audit trail for the current case.",
    keywords: ["audit", "log", "history"],
    coreHub: "briefRelease",
  },
  auditChain: {
    summary: "SHA-256 audit chain verification and forensic ledger.",
    whenToUse: "Use when you need to verify the hash-chained audit log before release.",
    keywords: ["audit chain", "hash", "verify", "ledger"],
    coreHub: "briefRelease",
  },
  governance: {
    summary: "Watchlists, merges, schema, ingest, and release controls.",
    whenToUse: "Use when you need governance tabs for watches, merges, schema, ingest, or release.",
    keywords: ["governance", "watchlists", "schema", "ingest"],
    coreHub: "briefRelease",
  },
  caseCompare: {
    summary: "Diff two visible cases for shared and exclusive entities.",
    whenToUse: "Use when you need a side-by-side overlap report between two investigations.",
    keywords: ["case diff", "overlap", "compare cases"],
    coreHub: "briefRelease",
  },
  blueprints: {
    summary: "Curated case templates with dry-run apply.",
    whenToUse: "Use when you want to seed a case from a passive investigation blueprint.",
    keywords: ["blueprints", "templates", "seed"],
    coreHub: "collect",
  },
  playbooks: {
    summary: "Passive playbooks and collection orchestration.",
    whenToUse: "Use when you need to plan or dry-run passive collection for the current case.",
    keywords: ["collect", "playbooks", "collection", "orchestrate"],
    coreHub: "collect",
  },
  collectors: {
    summary: "Passive collector catalog and sidecar registry.",
    whenToUse: "Use when you need to see which passive collectors are available and compatible.",
    keywords: ["collectors", "sidecars", "catalog"],
    coreHub: "collect",
  },
  connectors: {
    summary: "Outbound MCP servers, tool classification, and pending EXT proposals.",
    whenToUse: "Use when you need to call a configured passive MCP tool and review the fenced result.",
    keywords: ["mcp", "connectors", "servers", "tools"],
    coreHub: "collect",
  },
  proposals: {
    summary: "AI proposal review queue with explicit accept or reject.",
    whenToUse: "Use when agent proposals are waiting and nothing should write until you decide.",
    keywords: ["proposals", "ai review", "accept", "reject"],
    coreHub: "collect",
  },
  stix: {
    summary: "STIX 2.1 indicator preview and dry-run import.",
    whenToUse: "Use when you need to preview a STIX export or dry-run an indicator import.",
    keywords: ["stix", "indicators", "export", "import"],
    coreHub: "briefRelease",
  },
  board: {
    summary: "Persistent investigation board with pinned entities, notes, and frames.",
    whenToUse: "Use when you need a saved link chart, analyst notes, and a briefing SVG export.",
    keywords: ["board", "link chart", "investigation board", "sticky note", "auto-layout"],
    coreHub: "mapGraph",
  },
};

type IntentStudioId = keyof typeof STUDIO_INTENTS;
type MissingIntentStudio = Exclude<StudioId, IntentStudioId>;
type ExtraIntentStudio = Exclude<IntentStudioId, StudioId>;
type StudioIntentCoverageOk = MissingIntentStudio extends never
  ? ExtraIntentStudio extends never
    ? true
    : ExtraIntentStudio
  : MissingIntentStudio;
const studioIntentCoverageOk: StudioIntentCoverageOk = true;

export function studioIntentCoverageIsComplete(): boolean {
  return studioIntentCoverageOk;
}

export function workflowById(workflowId: string): GuidedWorkflow | undefined {
  return GUIDED_WORKFLOWS.find((workflow) => workflow.id === workflowId);
}

export function studioLabel(studioId: StudioId): string {
  return VIEW_LABELS[studioId];
}

function normalizeQuery(query: string): string {
  return query.trim().toLowerCase();
}

function includesNeedle(haystack: string, needle: string): boolean {
  return haystack.toLowerCase().includes(needle);
}

function scoreText(query: string, title: string, whenToUse: string, keywords: readonly string[]): number {
  if (query.length === 0) {
    return 1;
  }
  const titleText = title.toLowerCase();
  if (titleText === query) {
    return 100;
  }
  if (titleText.startsWith(query)) {
    return 90;
  }
  if (titleText.includes(query)) {
    return 80;
  }
  if (keywords.some((keyword) => keyword.toLowerCase() === query)) {
    return 70;
  }
  if (keywords.some((keyword) => includesNeedle(keyword, query) || query.includes(keyword.toLowerCase()))) {
    return 60;
  }
  if (includesNeedle(whenToUse, query)) {
    return 40;
  }
  return 0;
}

function compareHits(left: IntentSearchHit, right: IntentSearchHit): number {
  if (right.score !== left.score) {
    return right.score - left.score;
  }
  if (left.kind !== right.kind) {
    return left.kind === "workflow" ? -1 : 1;
  }
  return left.title.localeCompare(right.title);
}

export function searchIntentsAndWorkflows(query: string): IntentSearchHit[] {
  const needle = normalizeQuery(query);
  const workflowHits: IntentSearchHit[] = GUIDED_WORKFLOWS.flatMap((workflow) => {
    const score = scoreText(needle, workflow.title, `${workflow.goal} ${workflow.whenToUse}`, workflow.keywords);
    if (score === 0) {
      return [];
    }
    return [
      {
        kind: "workflow" as const,
        id: workflow.id,
        title: workflow.title,
        whenToUse: workflow.whenToUse,
        score: needle.length === 0 ? score : score + 5,
        workflow,
      },
    ];
  });
  const studioHits: IntentSearchHit[] = APP_VIEWS.flatMap((studioId) => {
    const intent = STUDIO_INTENTS[studioId];
    const title = VIEW_LABELS[studioId];
    const score = scoreText(
      needle,
      title,
      `${intent.summary} ${intent.whenToUse}`,
      intent.keywords,
    );
    if (score === 0) {
      return [];
    }
    return [
      {
        kind: "studio" as const,
        id: studioId,
        title,
        whenToUse: intent.whenToUse,
        score,
        studioId,
      },
    ];
  });
  return [...workflowHits, ...studioHits].sort(compareHits);
}
