import type { CentralityReport } from "../../api/types";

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

export function centralityProgressLabel(completed: number, total: number, phase: string): string {
  if (total <= 0) {
    return `Computing centrality · ${phase}`;
  }
  const percent = Math.min(100, Math.round((completed / total) * 100));
  return `Computing centrality · ${phase} ${percent}%`;
}
