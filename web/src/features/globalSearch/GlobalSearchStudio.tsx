import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  GlobalSearchStudioHit,
  GlobalSearchStudioResponse,
  InvestigationSummary,
  Marking,
} from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import { ProvenanceBadge } from "../../components/ProvenanceBadge";
import {
  GLOBAL_SEARCH_DEBOUNCE_MS,
  GLOBAL_SEARCH_KIND_PILLS,
  GLOBAL_SEARCH_PROVENANCE_PILLS,
  GLOBAL_SEARCH_TLP_OPTIONS,
  createInitialGlobalSearchState,
  kindCount,
  openHitSelection,
  patchGlobalSearchState,
  splitHighlightedText,
  toGlobalSearchStudioQuery,
  visibleCaseFacets,
  type GlobalSearchUiState,
} from "./globalSearchState";

type Props = {
  client: ApiClient;
  cases: InvestigationSummary[];
  caseMarking?: Marking;
  onOpenHit: (hit: GlobalSearchStudioHit) => void;
};

const CONTROL = "rounded-[3px] border px-2 py-1 text-[12px]";

export function GlobalSearchStudio({ client, cases, caseMarking = "tlp:amber", onOpenHit }: Props) {
  const [ui, setUi] = useState<GlobalSearchUiState>(() =>
    createInitialGlobalSearchState(caseMarking),
  );
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [response, setResponse] = useState<GlobalSearchStudioResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const loadGeneration = useRef(0);

  const patch = useCallback((partial: Partial<GlobalSearchUiState>) => {
    setUi((current) => patchGlobalSearchState(current, partial));
  }, []);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      setDebouncedQuery(ui.query);
    }, GLOBAL_SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(handle);
  }, [ui.query]);

  const requestState = useMemo(
    () => ({ ...ui, query: debouncedQuery }),
    [debouncedQuery, ui],
  );

  const load = useCallback(async () => {
    const generation = loadGeneration.current + 1;
    loadGeneration.current = generation;
    if (requestState.query.trim().length === 0) {
      setResponse(null);
      setError(null);
      setBusy(false);
      return;
    }
    setBusy(true);
    setError(null);
    const controller = new AbortController();
    try {
      const next = await client.searchGlobalStudio(
        toGlobalSearchStudioQuery(requestState),
        controller.signal,
      );
      if (loadGeneration.current !== generation) {
        return;
      }
      setResponse(next);
    } catch (caught) {
      if (loadGeneration.current !== generation) {
        return;
      }
      setResponse(null);
      setError(caught instanceof Error ? caught.message : "global search failed");
    } finally {
      if (loadGeneration.current === generation) {
        setBusy(false);
      }
    }
  }, [client, requestState]);

  useEffect(() => {
    void load();
  }, [load]);

  const facets = useMemo(
    () => visibleCaseFacets(cases, ui.maxTlp),
    [cases, ui.maxTlp],
  );

  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="global-search-studio">
      <header
        className="flex flex-col gap-2 border-b px-4 py-3"
        style={{ borderColor: "var(--border)" }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="text-[13px] font-semibold">Cross-Case Search</div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Ranked TLP-enforced search across entities, findings, sources, notes, and artifacts
          </div>
        </div>
        <input
          className={`${CONTROL} w-full`}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          value={ui.query}
          onChange={(event) => patch({ query: event.target.value })}
          placeholder="Search all visible cases"
          data-testid="global-search-input"
         aria-label="Global search input" />
        <div className="flex flex-wrap items-center gap-1.5" data-testid="global-search-kind-pills">
          {GLOBAL_SEARCH_KIND_PILLS.map((pill) => {
            const active = ui.kind === pill.id;
            const count = kindCount(response?.by_kind_counts, pill.id);
            return (
              <button
                key={pill.id}
                type="button"
                className={CONTROL}
                style={{
                  borderColor: active ? "var(--accent)" : "var(--border)",
                  color: active ? "var(--accent-text)" : "var(--text-muted)",
                }}
                onClick={() => patch({ kind: pill.id })}
                data-testid={`global-search-kind-${pill.id}`}
              >
                {pill.label}
                {response ? ` ${count}` : ""}
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {GLOBAL_SEARCH_PROVENANCE_PILLS.map((badge) => {
            const active = ui.provenance === badge;
            return (
              <button
                key={badge}
                type="button"
                className={CONTROL}
                style={{
                  borderColor: active ? "var(--accent)" : "var(--border)",
                  color: active ? "var(--accent-text)" : "var(--text-muted)",
                }}
                onClick={() => patch({ provenance: active ? "" : badge })}
                data-testid={`global-search-prov-${badge}`}
              >
                {badge}
              </button>
            );
          })}
          <select
            className={CONTROL}
            style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
            value={ui.maxTlp}
            onChange={(event) => patch({ maxTlp: event.target.value as Marking | "" })}
            data-testid="global-search-tlp"
           aria-label="Global search tlp">
            {GLOBAL_SEARCH_TLP_OPTIONS.map((option) => (
              <option key={option.label} value={option.id}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-1.5" data-testid="global-search-case-facets">
          <button
            type="button"
            className={CONTROL}
            style={{
              borderColor: ui.caseId ? "var(--border)" : "var(--accent)",
              color: ui.caseId ? "var(--text-muted)" : "var(--accent-text)",
            }}
            onClick={() => patch({ caseId: "" })}
          >
            All cases
          </button>
          {facets.map((row) => {
            const active = ui.caseId === row.investigation.id;
            const count = response?.by_case_counts[row.investigation.id] ?? 0;
            return (
              <button
                key={row.investigation.id}
                type="button"
                className={CONTROL}
                style={{
                  borderColor: active ? "var(--accent)" : "var(--border)",
                  color: active ? "var(--accent-text)" : "var(--text-muted)",
                }}
                onClick={() => patch({ caseId: active ? "" : row.investigation.id })}
              >
                {row.investigation.name}
                {response ? ` ${count}` : ""}
              </button>
            );
          })}
        </div>
        {response && response.redacted_count > 0 && (
          <div
            className="text-[11px]"
            style={{ color: "var(--text-muted)" }}
            data-testid="global-search-redacted"
          >
            {response.redacted_count} record{response.redacted_count === 1 ? "" : "s"} withheld by
            the TLP ceiling
          </div>
        )}
      </header>
      <div className="min-h-0 flex-1 overflow-auto">
        {error && (
          <div className="px-4 py-3 text-[12px]" style={{ color: "var(--danger)" }}>
            {error}
          </div>
        )}
        {busy && (
          <div className="px-4 py-3 text-[12px]" style={{ color: "var(--text-muted)" }}>
            Searching…
          </div>
        )}
        {!busy && !error && ui.query.trim().length === 0 && (
          <div className="px-4 py-6 text-[12px]" style={{ color: "var(--text-muted)" }}>
            Type a query to search every visible case.
          </div>
        )}
        {!busy && !error && response && response.hits.length === 0 && ui.query.trim().length > 0 && (
          <div className="px-4 py-6 text-[12px]" style={{ color: "var(--text-muted)" }}>
            No visible matches.
          </div>
        )}
        {response?.hits.map((hit) => (
          <article
            key={`${hit.case_id}:${hit.kind}:${hit.record_id}`}
            className="border-b px-4 py-2"
            style={{ borderColor: "var(--border)" }}
            data-testid="global-search-hit"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="mono text-[10px] uppercase" style={{ color: "var(--text-faint)" }}>
                {hit.kind}
              </span>
              <ProvenanceBadge provenance={hit.provenance} />
              <MarkingPill marking={hit.tlp} />
              <span className="text-[12px] font-semibold">{hit.title}</span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {hit.case_title}
              </span>
              <button
                type="button"
                className={`${CONTROL} ml-auto`}
                style={{ borderColor: "var(--accent)", color: "var(--accent-text)" }}
                onClick={() => onOpenHit(hit)}
                data-testid="global-search-open"
              >
                Open in Case
              </button>
            </div>
            <div className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
              {hit.subtitle}
              {hit.admiralty ? ` · ${hit.admiralty}` : ""}
            </div>
            <HighlightedSnippet text={hit.snippet} terms={hit.matched_terms} />
          </article>
        ))}
      </div>
    </div>
  );
}

function HighlightedSnippet({ text, terms }: { text: string; terms: readonly string[] }) {
  const parts = splitHighlightedText(text, terms);
  return (
    <p className="mt-1 text-[12px]" data-testid="global-search-snippet">
      {parts.map((part, index) =>
        part.matched ? (
          <mark key={`${index}:${part.text}`} style={{ background: "rgba(78, 128, 189, 0.28)", color: "inherit" }}>
            {part.text}
          </mark>
        ) : (
          <span key={`${index}:${part.text}`}>{part.text}</span>
        ),
      )}
    </p>
  );
}

export function globalSearchOpenTarget(hit: GlobalSearchStudioHit) {
  return openHitSelection(hit);
}
