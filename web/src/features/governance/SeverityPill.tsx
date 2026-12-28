import type { WatchSeverity } from "../../api/types";
import { PALETTE } from "../../styles/palette";

const STYLES: Record<WatchSeverity, { bg: string; fg: string; border: string }> = {
  info: {
    bg: "rgba(107, 117, 136, 0.12)",
    fg: PALETTE.textMuted,
    border: "rgba(107, 117, 136, 0.28)",
  },
  low: {
    bg: PALETTE.successSoft,
    fg: PALETTE.success,
    border: PALETTE.successBorder,
  },
  medium: {
    bg: PALETTE.warningSoft,
    fg: PALETTE.warning,
    border: PALETTE.warningBorder,
  },
  high: {
    bg: "rgba(196, 139, 59, 0.12)",
    fg: PALETTE.warning,
    border: PALETTE.warningBorder,
  },
  critical: {
    bg: PALETTE.dangerSoft,
    fg: PALETTE.danger,
    border: PALETTE.dangerBorder,
  },
};

type Props = {
  severity: WatchSeverity | string;
};

export function SeverityPill({ severity }: Props) {
  const key = (severity in STYLES ? severity : "info") as WatchSeverity;
  const style = STYLES[key];
  return (
    <span
      className="mono inline-flex items-center rounded-[2px] px-1.5 py-[1px] text-[10px] font-semibold uppercase tracking-wide"
      style={{
        background: style.bg,
        color: style.fg,
        border: `1px solid ${style.border}`,
      }}
      data-testid="severity-pill"
      data-severity={key}
    >
      {key}
    </span>
  );
}
