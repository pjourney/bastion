import { provenanceBadge } from "../api/client";
import type { Provenance } from "../api/types";
import { provenanceTone, type ProvenanceCode } from "../styles/palette";

type Props = {
  provenance: Provenance | string;
  title?: string;
};

export function ProvenanceBadge({ provenance, title }: Props) {
  const badge = provenanceBadge(provenance) as ProvenanceCode;
  const style = provenanceTone(badge);
  return (
    <span
      className="mono inline-flex items-center rounded-[2px] px-1.5 py-[1px] text-[10px] font-semibold tracking-wide"
      style={{
        background: style.bg,
        color: style.fg,
        border: `1px solid ${style.border}`,
      }}
      title={title ?? provenance}
      data-testid="provenance-badge"
      data-badge={badge}
    >
      {badge}
    </span>
  );
}
