import type { CentralityReport } from "../../api/types";
import type { CentralityMetric } from "./analyticsState";

export function BetweennessMethodBadge({ report }: { report: CentralityReport }) {
  if (report.method !== "sampled") {
    return (
      <span
        className="rounded-[2px] border px-1.5 py-0.5 text-[10px]"
        style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
        data-testid="centrality-exact-badge"
        title="Exact Brandes betweenness"
      >
        Exact betweenness
      </span>
    );
  }
  const tooltip = `Approximate betweenness from ${report.pivots} seeded pivots (seed ${report.seed}). Estimated error ${report.estimated_error.toFixed(3)}. PageRank and k-core stay exact.`;
  return (
    <span
      className="rounded-[2px] border px-1.5 py-0.5 text-[10px] font-medium"
      style={{ borderColor: "var(--warn)", color: "var(--warn)" }}
      data-testid="centrality-approx-badge"
      title={tooltip}
    >
      Approximate ({report.pivots} pivots)
    </span>
  );
}

function exactMetricLabel(metric: CentralityMetric): string {
  switch (metric) {
    case "pagerank":
      return "PageRank";
    case "degree":
      return "Degree";
    case "core_number":
      return "K-core";
    case "betweenness":
      return "Betweenness";
  }
}

/** Badge for the metric currently ranked on screen. Approximate only for betweenness. */
export function CentralityMetricBadge({
  report,
  metric,
}: {
  report: CentralityReport;
  metric: CentralityMetric;
}) {
  if (metric === "betweenness") {
    return <BetweennessMethodBadge report={report} />;
  }
  const label = exactMetricLabel(metric);
  return (
    <span
      className="rounded-[2px] border px-1.5 py-0.5 text-[10px]"
      style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
      data-testid="centrality-exact-badge"
      title={`${label} is exact. Approximate labeling applies only when betweenness is on screen.`}
    >
      Exact
    </span>
  );
}

export function centralityProgressLabel(completed: number, total: number, phase: string): string {
  if (total <= 0) {
    return `Computing centrality · ${phase}`;
  }
  const percent = Math.min(100, Math.round((completed / total) * 100));
  return `Computing centrality · ${phase} ${percent}%`;
}
