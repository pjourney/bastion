import type { Marking } from "../api/types";
import { tlpTone } from "../styles/palette";

const LABELS: Record<Marking, string> = {
  unmarked: "UNMARKED",
  "tlp:clear": "TLP:CLEAR",
  "tlp:green": "TLP:GREEN",
  "tlp:amber": "TLP:AMBER",
  "tlp:amber+strict": "TLP:AMBER+STRICT",
  "tlp:red": "TLP:RED",
};

type Props = {
  marking: Marking | string;
};

export function MarkingPill({ marking }: Props) {
  const key = (marking in LABELS ? marking : "unmarked") as Marking;
  const tone = tlpTone(key);
  return (
    <span
      className="mono inline-flex items-center gap-1.5 rounded-[2px] border px-2 py-0.5 text-[10px] font-semibold tracking-wider"
      style={{
        color: tone.fg,
        borderColor: tone.border,
        background: tone.bg,
      }}
      data-testid="marking-pill"
    >
      <span
        className="inline-block h-1.5 w-1.5 rounded-full"
        style={{ background: tone.fg }}
      />
      {LABELS[key]}
    </span>
  );
}
