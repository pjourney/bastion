/** Institutional workbench palette. CSS variables in `index.css` stay in sync. */

export const PALETTE = {
  bgCanvas: "#0c0e12",
  bgChrome: "#11141a",
  bgElevated: "#161a22",
  bgInset: "#0e1116",
  bgHover: "#1d222c",
  borderSubtle: "#202530",
  border: "#2a3140",
  borderStrong: "#3a4356",
  text: "#e8ecf2",
  textMuted: "#9ca6b8",
  textFaint: "#6b7588",
  accent: "#4e80bd",
  accentHover: "#6091cc",
  accentActive: "#3e6da6",
  accentFocus: "rgba(78, 128, 189, 0.40)",
  accentSoft: "rgba(78, 128, 189, 0.14)",
  accentSelection: "rgba(78, 128, 189, 0.12)",
  success: "#3d9970",
  successSoft: "rgba(61, 153, 112, 0.12)",
  successBorder: "rgba(61, 153, 112, 0.28)",
  warning: "#c48b3b",
  warningSoft: "rgba(196, 139, 59, 0.09)",
  warningBorder: "rgba(196, 139, 59, 0.26)",
  danger: "#c95454",
  dangerSoft: "rgba(201, 84, 84, 0.12)",
  dangerBorder: "rgba(201, 84, 84, 0.28)",
  col: "#3d9970",
  ext: "#4e80bd",
  anl: "#c48b3b",
  ai: "#8a72c4",
  onAccent: "#f4f7fb",
  highlight: "#e8ecf2",
} as const;

export type ProvenanceCode = "COL" | "EXT" | "ANL" | "AI";

export type ToneSwatch = {
  fg: string;
  bg: string;
  border: string;
};

const PROVENANCE_TONES: Record<ProvenanceCode, ToneSwatch> = {
  COL: { fg: PALETTE.col, bg: PALETTE.successSoft, border: PALETTE.successBorder },
  EXT: { fg: PALETTE.ext, bg: PALETTE.accentSoft, border: PALETTE.accentFocus },
  ANL: { fg: PALETTE.anl, bg: PALETTE.warningSoft, border: PALETTE.warningBorder },
  AI: {
    fg: PALETTE.ai,
    bg: "rgba(138, 114, 196, 0.12)",
    border: "rgba(138, 114, 196, 0.28)",
  },
};

const UNMARKED_TONE: ToneSwatch = {
  fg: PALETTE.textFaint,
  bg: "rgba(107, 117, 136, 0.12)",
  border: "rgba(107, 117, 136, 0.28)",
};

const TLP_TONES: Record<string, ToneSwatch> = {
  unmarked: UNMARKED_TONE,
  "tlp:clear": { fg: PALETTE.textMuted, bg: "rgba(156, 166, 184, 0.12)", border: "rgba(156, 166, 184, 0.28)" },
  "tlp:green": { fg: PALETTE.success, bg: PALETTE.successSoft, border: PALETTE.successBorder },
  "tlp:amber": { fg: PALETTE.warning, bg: PALETTE.warningSoft, border: PALETTE.warningBorder },
  "tlp:amber+strict": { fg: PALETTE.warning, bg: PALETTE.warningSoft, border: PALETTE.warningBorder },
  "tlp:red": { fg: PALETTE.danger, bg: PALETTE.dangerSoft, border: PALETTE.dangerBorder },
};

export function provenanceTone(code: ProvenanceCode): ToneSwatch {
  return PROVENANCE_TONES[code];
}

export function tlpTone(marking: string): ToneSwatch {
  return TLP_TONES[marking] ?? UNMARKED_TONE;
}

function channelLuminance(channel: number): number {
  const scaled = channel / 255;
  if (scaled <= 0.04045) {
    return scaled / 12.92;
  }
  return ((scaled + 0.055) / 1.055) ** 2.4;
}

function hexLuminance(hex: string): number {
  const normalized = hex.replace("#", "");
  const value = Number.parseInt(normalized, 16);
  const red = (value >> 16) & 255;
  const green = (value >> 8) & 255;
  const blue = value & 255;
  return (
    0.2126 * channelLuminance(red) +
    0.7152 * channelLuminance(green) +
    0.0722 * channelLuminance(blue)
  );
}

export function contrastRatio(foreground: string, background: string): number {
  const first = hexLuminance(foreground);
  const second = hexLuminance(background);
  const lighter = Math.max(first, second);
  const darker = Math.min(first, second);
  return (lighter + 0.05) / (darker + 0.05);
}
