import { PALETTE } from "../styles/palette";

type Props = {
  grade: string | null | undefined;
};

const GRADE_RE = /^[A-F][1-6]$/i;

export function AdmiraltyBadge({ grade }: Props) {
  if (!grade || !GRADE_RE.test(grade.trim())) {
    return null;
  }
  const normalized = grade.trim().toUpperCase();
  const source = normalized.charAt(0);
  const info = normalized.charAt(1);
  const tone =
    source <= "B" && info <= "2"
      ? { fg: PALETTE.success, bg: PALETTE.successSoft, border: PALETTE.successBorder }
      : source <= "C" && info <= "3"
        ? { fg: PALETTE.warning, bg: PALETTE.warningSoft, border: PALETTE.warningBorder }
        : { fg: PALETTE.danger, bg: PALETTE.dangerSoft, border: PALETTE.dangerBorder };
  return (
    <span
      className="mono inline-flex items-center rounded-[2px] px-1.5 py-[1px] text-[10px] font-semibold tracking-wide"
      style={{
        color: tone.fg,
        background: tone.bg,
        border: `1px solid ${tone.border}`,
      }}
      title={`NATO Admiralty ${normalized}`}
      data-testid="admiralty-badge"
      data-grade={normalized}
    >
      {normalized}
    </span>
  );
}
