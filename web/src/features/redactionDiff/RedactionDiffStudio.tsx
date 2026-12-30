import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import { triggerBlobDownload } from "../../api/client";
import type { AppView, Marking, RedactionDiffView } from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import { ProvenanceBadge } from "../../components/ProvenanceBadge";
import {
  REDACTION_DIFF_KIND_PILLS,
  REDACTION_DIFF_PRESETS,
  REDACTION_DIFF_STATUS_PILLS,
  allowedDiffCeilings,
  applyRedactionDiffPreset,
  callerDiffCeiling,
  clampDiffCeiling,
  createInitialRedactionDiffState,
  filterRedactionDiffItems,
  sortRedactionDiffItemsByStatus,
  statusTone,
  summarizeVisible,
  toRedactionDiffQuery,
  type RedactionDiffUiState,
} from "./redactionDiffState";

type Props = {
  client: ApiClient;
  caseId: string;
  caseMarking?: Marking;
  onOpenStudio: (view: AppView) => void;
};

const CONTROL = "rounded-[3px] border px-2 py-1 text-[12px]";

export function RedactionDiffStudio({
  client,
  caseId,
  caseMarking = "tlp:clear",
  onOpenStudio,
}: Props) {
  const callerCeiling = callerDiffCeiling(caseMarking);
  const ceilingOptions = allowedDiffCeilings(callerCeiling);
  const [ui, setUi] = useState<RedactionDiffUiState>(() =>
    createInitialRedactionDiffState(callerCeiling),
  );
  const [view, setView] = useState<RedactionDiffView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sortByStatus, setSortByStatus] = useState(false);
  const loadGeneration = useRef(0);

  const patch = useCallback((partial: Partial<RedactionDiffUiState>) => {
    setUi((current) => ({ ...current, ...partial }));
  }, []);

  const load = useCallback(async () => {
    const generation = loadGeneration.current + 1;
    loadGeneration.current = generation;
    setBusy(true);
    setError(null);
    try {
      const next = await client.getRedactionDiff(
        caseId,
        toRedactionDiffQuery(
          {
            ...ui,
            baselineTlp: clampDiffCeiling(ui.baselineTlp, callerCeiling),
            targetTlp: clampDiffCeiling(ui.targetTlp, ui.baselineTlp),
          },
          callerCeiling,
        ),
      );
      if (loadGeneration.current !== generation) {
        return;
      }
      setView(next);
    } catch (caught) {
      if (loadGeneration.current !== generation) {
        return;
      }
      setView(null);
      setError(caught instanceof Error ? caught.message : "redaction diff failed");
    } finally {
      if (loadGeneration.current === generation) {
        setBusy(false);
      }
    }
  }, [callerCeiling, caseId, client, ui.baselineTlp, ui.kind, ui.targetTlp]);

  useEffect(() => {
    void load();
  }, [load]);

  const rows = useMemo(() => {
    const filtered = view ? filterRedactionDiffItems(view.items, ui) : [];
    return sortByStatus ? sortRedactionDiffItemsByStatus(filtered) : filtered;
  }, [sortByStatus, ui, view]);
  const kpis = summarizeVisible(view);

  const exportAtTarget = useCallback(async () => {
    const download = await client.exportInvestigation(caseId, {
      format: "archive",
      maxMarking: ui.targetTlp,
    });
    triggerBlobDownload(download);
    onOpenStudio("releaseReadiness");
  }, [caseId, client, onOpenStudio, ui.targetTlp]);

  return (
    <div className="flex h-full min-h-0 flex-col" data-testid="redaction-diff-studio">
      <header
        className="flex flex-wrap items-center gap-3 border-b px-4 py-3"
        style={{ borderColor: "var(--border)" }}
      >
        <div>
          <div className="text-[11px] uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
            Governance
          </div>
          <div className="text-[15px] font-semibold">Redaction Diff</div>
        </div>
        <label className="text-[12px]">
          Baseline TLP
          <select
            className="ml-2 rounded-[3px] border bg-transparent px-1 py-0.5"
            style={{ borderColor: "var(--border)" }}
            value={ui.baselineTlp}
            data-testid="redaction-diff-baseline"
            onChange={(event) => {
              const next = ceilingOptions.find((ceiling) => ceiling === event.target.value);
              if (!next) {
                return;
              }
              patch({
                baselineTlp: next,
                targetTlp: clampDiffCeiling(ui.targetTlp, next),
              });
            }}
          >
            {ceilingOptions.map((ceiling) => (
              <option key={ceiling} value={ceiling}>
                {ceiling.toUpperCase()}
              </option>
            ))}
          </select>
        </label>
        <label className="text-[12px]">
          Release target TLP
          <select
            className="ml-2 rounded-[3px] border bg-transparent px-1 py-0.5"
            style={{ borderColor: "var(--border)" }}
            value={ui.targetTlp}
            data-testid="redaction-diff-target"
            onChange={(event) => {
              const next = ceilingOptions.find((ceiling) => ceiling === event.target.value);
              if (next) {
                patch({ targetTlp: clampDiffCeiling(next, ui.baselineTlp) });
              }
            }}
          >
            {allowedDiffCeilings(ui.baselineTlp).map((ceiling) => (
              <option key={ceiling} value={ceiling}>
                {ceiling.toUpperCase()}
              </option>
            ))}
          </select>
        </label>
        {REDACTION_DIFF_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className={CONTROL}
            style={{ borderColor: "var(--border)" }}
            data-testid={`redaction-diff-preset-${preset.id}`}
            onClick={() =>
              setUi((current) =>
                applyRedactionDiffPreset(current, preset.baseline, preset.target, callerCeiling),
              )
            }
          >
            {preset.label}
          </button>
        ))}
        <button
          type="button"
          className={CONTROL}
          style={{ borderColor: "var(--accent)", color: "var(--accent-text)" }}
          data-testid="redaction-diff-export"
          onClick={() => {
            void exportAtTarget();
          }}
        >
          Jump to Release Gate / Export at Target TLP
        </button>
      </header>
      <div
        className="grid grid-cols-4 gap-2 border-b px-4 py-2 text-[12px]"
        style={{ borderColor: "var(--border)" }}
        data-testid="redaction-diff-kpis"
      >
        <Kpi label="Kept" value={String(kpis.kept)} testId="redaction-diff-kept" />
        <Kpi label="Withheld" value={String(kpis.withheld)} testId="redaction-diff-withheld" />
        <Kpi label="Pruned" value={String(kpis.pruned)} testId="redaction-diff-pruned" />
        <Kpi label="Release Ratio" value={kpis.ratio} testId="redaction-diff-ratio" />
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2" style={{ borderColor: "var(--border)" }}>
        {REDACTION_DIFF_KIND_PILLS.map((pill) => (
          <button
            key={pill.id}
            type="button"
            className={CONTROL}
            style={{
              borderColor: ui.kind === pill.id ? "var(--accent)" : "var(--border)",
            }}
            data-testid={`redaction-diff-kind-${pill.id}`}
            onClick={() => patch({ kind: pill.id })}
          >
            {pill.label}
          </button>
        ))}
        {REDACTION_DIFF_STATUS_PILLS.map((pill) => (
          <button
            key={pill.id}
            type="button"
            className={CONTROL}
            style={{
              borderColor: ui.status === pill.id ? "var(--accent)" : "var(--border)",
            }}
            data-testid={`redaction-diff-status-${pill.id}`}
            onClick={() => patch({ status: pill.id })}
          >
            {pill.label}
          </button>
        ))}
        <input
          className="min-w-[180px] flex-1 rounded-[3px] border bg-transparent px-2 py-1 text-[12px]"
          style={{ borderColor: "var(--border)" }}
          value={ui.query}
          placeholder="Search labels, ids, reasons"
          data-testid="redaction-diff-search"
          onChange={(event) => patch({ query: event.target.value })}
         aria-label="Redaction diff search" />
      </div>
      {error && (
        <div className="px-4 py-2 text-[12px]" style={{ color: "var(--danger)" }} data-testid="redaction-diff-error">
          {error}
        </div>
      )}
      {busy && !view && (
        <div className="px-4 py-2 text-[12px]" style={{ color: "var(--text-muted)" }}>
          Loading classification diff…
        </div>
      )}
      <div className="min-h-0 flex-1 overflow-auto">
        <table
          className="min-w-[720px] w-full border-collapse text-left text-[12px]"
          data-testid="redaction-diff-table"
        >
          <thead>
            <tr style={{ color: "var(--text-muted)" }}>
              <th className="px-3 py-2 font-medium">Kind</th>
              <th className="px-3 py-2 font-medium">Label</th>
              <th className="px-3 py-2 font-medium">TLP</th>
              <th className="px-3 py-2 font-medium">Provenance</th>
              <th className="px-3 py-2 font-medium">
                <button
                  type="button"
                  className="bg-transparent p-0"
                  data-testid="redaction-diff-sort-status"
                  onClick={() => setSortByStatus((current) => !current)}
                >
                  Status
                </button>
              </th>
              <th className="px-3 py-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((item) => (
              <tr
                key={`${item.kind}-${item.record_id}`}
                className="border-t"
                style={{ borderColor: "var(--border)" }}
                data-testid="redaction-diff-row"
              >
                <td className="px-3 py-1.5">{item.kind}</td>
                <td className="px-3 py-1.5">{item.label}</td>
                <td className="px-3 py-1.5">
                  <MarkingPill marking={item.record_tlp} />
                </td>
                <td className="px-3 py-1.5">
                  <ProvenanceBadge provenance={item.provenance} />
                </td>
                <td className="px-3 py-1.5">
                  <span
                    className="rounded-[2px] border px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                    style={{ borderColor: statusTone(item.status), color: statusTone(item.status) }}
                  >
                    {item.status}
                  </span>
                </td>
                <td className="px-3 py-1.5">
                  <span className="mono text-[11px]">{item.reason_code}</span>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {item.detail}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Kpi({ label, value, testId }: { label: string; value: string; testId: string }) {
  return (
    <div data-testid={testId}>
      <div className="text-[10px] uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
        {label}
      </div>
      <div className="text-[16px] font-semibold">{value}</div>
    </div>
  );
}
