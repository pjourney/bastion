import { entityKindLabel } from "../../api/client";
import type { Entity, Marking } from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import { entityDisplay } from "../../lib/format";

export type EntityActionBarProps = {
  entity: Entity;
  caseMarking: Marking;
  onOpenDossier360: (entityId: string) => void;
  onSearchAround: (entityId: string) => void;
  onOpenTimeline: (entityId: string) => void;
  onCrossCaseSweep: (entityId: string) => void;
  onCheckContradictions: (entityId: string) => void;
  onClearSelection: () => void;
};

const ACTION_BUTTON_CLASS = "rounded-[3px] border px-2 py-0.5 text-[11px]";

export function EntityActionBar({
  entity,
  caseMarking,
  onOpenDossier360,
  onSearchAround,
  onOpenTimeline,
  onCrossCaseSweep,
  onCheckContradictions,
  onClearSelection,
}: EntityActionBarProps) {
  return (
    <div
      className="flex flex-wrap items-center gap-2 border-b px-3 py-1.5"
      style={{ borderColor: "var(--border)", background: "rgba(17, 22, 29, 0.88)" }}
      data-testid="entity-action-bar"
    >
      <div className="min-w-0">
        <div className="truncate text-[12px] font-semibold" data-testid="entity-action-bar-name">
          {entityDisplay(entity)}
        </div>
        <div className="text-[10px] uppercase tracking-wider" style={{ color: "var(--text-faint)" }}>
          {entityKindLabel(entity.kind)}
        </div>
      </div>
      <MarkingPill marking={caseMarking} />
      <div className="ml-auto flex flex-wrap items-center gap-1">
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          data-testid="entity-action-dossier360"
          onClick={() => onOpenDossier360(entity.id)}
        >
          Dossier 360
        </button>
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          data-testid="entity-action-search-around"
          onClick={() => onSearchAround(entity.id)}
        >
          Search Around Graph
        </button>
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          data-testid="entity-action-timeline"
          onClick={() => onOpenTimeline(entity.id)}
        >
          Timeline
        </button>
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          data-testid="entity-action-cross-case"
          onClick={() => onCrossCaseSweep(entity.id)}
        >
          Cross-Case Sweep
        </button>
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
          data-testid="entity-action-contradictions"
          onClick={() => onCheckContradictions(entity.id)}
        >
          Check Contradictions
        </button>
        <button
          type="button"
          className={ACTION_BUTTON_CLASS}
          style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
          data-testid="entity-action-clear"
          onClick={onClearSelection}
        >
          Clear Selection
        </button>
      </div>
    </div>
  );
}
