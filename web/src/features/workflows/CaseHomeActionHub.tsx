import type { CaseRecommendation } from "./caseRecommendations";
import { GUIDED_WORKFLOWS, type StudioId } from "./workflowCatalog";

type Props = {
  recommendations: readonly CaseRecommendation[];
  onStartWorkflow: (workflowId: string) => void;
  onOpenStudio: (studioId: StudioId) => void;
};

const PRIORITY_LABEL: Record<CaseRecommendation["priority"], string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
};

const PRIORITY_COLOR: Record<CaseRecommendation["priority"], string> = {
  high: "var(--danger)",
  medium: "var(--marking)",
  low: "var(--text-muted)",
};

export function CaseHomeActionHub({ recommendations, onStartWorkflow, onOpenStudio }: Props) {
  return (
    <div className="mb-4 grid gap-3" data-testid="case-home-action-hub">
      <section
        className="rounded-[3px] border p-3"
        style={{ borderColor: "var(--border-strong)", background: "var(--bg-1)" }}
        data-testid="recommended-next-actions"
      >
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-[10px] font-semibold uppercase tracking-[0.14em]" style={{ color: "var(--text-faint)" }}>
            Recommended Next Actions
          </h2>
          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Live from this case — proposals, hypotheses, findings, and audit.
          </span>
        </div>
        {recommendations.length === 0 ? (
          <p className="text-[12px]" style={{ color: "var(--text-muted)" }} data-testid="recommendations-empty">
            No urgent next actions. Pick a workflow below or open a specialist studio.
          </p>
        ) : (
          <ul className="grid gap-2">
            {recommendations.map((recommendation) => (
              <li
                key={recommendation.id}
                className="flex flex-wrap items-start justify-between gap-3 rounded-[3px] border px-3 py-2"
                style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
                data-testid={`recommendation-${recommendation.id}`}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className="rounded-[2px] border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider"
                      style={{
                        color: PRIORITY_COLOR[recommendation.priority],
                        borderColor: "var(--border)",
                      }}
                    >
                      {PRIORITY_LABEL[recommendation.priority]}
                    </span>
                    <div className="text-[13px] font-semibold">{recommendation.title}</div>
                  </div>
                  <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {recommendation.reason}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {recommendation.workflowId ? (
                    <button
                      type="button"
                      className="rounded-[3px] px-2.5 py-1 text-[11px] font-semibold"
                      style={{ background: "var(--accent-fill)", color: "var(--on-accent)" }}
                      data-testid={`recommendation-start-${recommendation.id}`}
                      onClick={() => onStartWorkflow(recommendation.workflowId ?? "")}
                    >
                      Start Workflow
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="rounded-[3px] border px-2.5 py-1 text-[11px]"
                    style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
                    data-testid={`recommendation-open-${recommendation.id}`}
                    onClick={() => onOpenStudio(recommendation.targetStudio)}
                  >
                    Open Studio
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section
        className="rounded-[3px] border p-3"
        style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
        data-testid="quick-start-workflows"
      >
        <h2 className="text-[10px] font-semibold uppercase tracking-[0.14em]" style={{ color: "var(--text-faint)" }}>
          What do you want to do next?
        </h2>
        <p className="mt-1 mb-3 text-[12px]" style={{ color: "var(--text-muted)" }}>
          Quick Start Workflows keep the current case and selected entity while each step opens the matching studio.
        </p>
        <ul className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
          {GUIDED_WORKFLOWS.map((workflow) => (
            <li
              key={workflow.id}
              className="flex flex-col rounded-[3px] border p-3"
              style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
              data-testid={`overview-workflow-${workflow.id}`}
            >
              <div className="text-[13px] font-semibold">{workflow.title}</div>
              <p className="mt-1 flex-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                {workflow.whenToUse}
              </p>
              <button
                type="button"
                className="mt-3 self-start rounded-[3px] px-2.5 py-1 text-[11px] font-semibold"
                style={{ background: "var(--accent-fill)", color: "var(--on-accent)" }}
                data-testid={`overview-workflow-start-${workflow.id}`}
                onClick={() => onStartWorkflow(workflow.id)}
              >
                Start Workflow
              </button>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
