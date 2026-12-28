import { describe, expect, it } from "vitest";
import indexCss from "../index.css?raw";
import indexHtml from "../../index.html?raw";
import faviconSvg from "../../public/favicon.svg?raw";
import {
  PALETTE,
  contrastRatio,
  provenanceTone,
  tlpTone,
} from "./palette";

const PRODUCTION_SOURCES = import.meta.glob(
  ["../**/*.{ts,tsx,css}", "../../index.html", "../../public/favicon.svg"],
  { query: "?raw", eager: true, import: "default" },
) as Record<string, string>;

const LEGACY_HEX = [
  "#0b0f14",
  "#11161d",
  "#161d26",
  "#1b2430",
  "#2d72d2",
  "#238551",
  "#c87619",
  "#cd4246",
  "#7157d9",
  "#a66321",
  "#5b91e0",
  "#3d9b6a",
  "#d4923c",
  "#8f79e3",
];

describe("institutional palette tokens", () => {
  it("defines the charcoal surface hierarchy and restrained accent", () => {
    expect(PALETTE.bgCanvas).toBe("#0c0e12");
    expect(PALETTE.bgChrome).toBe("#11141a");
    expect(PALETTE.bgElevated).toBe("#161a22");
    expect(PALETTE.bgInset).toBe("#0e1116");
    expect(PALETTE.bgHover).toBe("#1d222c");
    expect(PALETTE.borderSubtle).toBe("#202530");
    expect(PALETTE.border).toBe("#2a3140");
    expect(PALETTE.borderStrong).toBe("#3a4356");
    expect(PALETTE.text).toBe("#e8ecf2");
    expect(PALETTE.textMuted).toBe("#9ca6b8");
    expect(PALETTE.textFaint).toBe("#6b7588");
    expect(PALETTE.accent).toBe("#4e80bd");
    expect(PALETTE.accentHover).toBe("#6091cc");
    expect(PALETTE.accentActive).toBe("#3e6da6");
    expect(PALETTE.accentFocus).toBe("rgba(78, 128, 189, 0.40)");
    expect(PALETTE.accentSoft).toBe("rgba(78, 128, 189, 0.14)");
    expect(PALETTE.accentSelection).toBe("rgba(78, 128, 189, 0.12)");
  });

  it("defines desaturated semantic, provenance, and TLP tones", () => {
    expect(PALETTE.success).toBe("#3d9970");
    expect(PALETTE.successSoft).toBe("rgba(61, 153, 112, 0.12)");
    expect(PALETTE.successBorder).toBe("rgba(61, 153, 112, 0.28)");
    expect(PALETTE.warning).toBe("#c48b3b");
    expect(PALETTE.warningSoft).toBe("rgba(196, 139, 59, 0.09)");
    expect(PALETTE.warningBorder).toBe("rgba(196, 139, 59, 0.26)");
    expect(PALETTE.danger).toBe("#c95454");
    expect(PALETTE.dangerSoft).toBe("rgba(201, 84, 84, 0.12)");
    expect(provenanceTone("COL").fg).toBe("#3d9970");
    expect(provenanceTone("EXT").fg).toBe("#4e80bd");
    expect(provenanceTone("ANL").fg).toBe("#c48b3b");
    expect(provenanceTone("AI").fg).toBe("#8a72c4");
    expect(tlpTone("tlp:clear").fg).toBe("#9ca6b8");
    expect(tlpTone("tlp:green").fg).toBe("#3d9970");
    expect(tlpTone("tlp:amber").fg).toBe("#c48b3b");
    expect(tlpTone("tlp:amber+strict").fg).toBe("#c48b3b");
    expect(tlpTone("tlp:red").fg).toBe("#c95454");
  });

  it("keeps primary and secondary text at WCAG AA on workbench surfaces", () => {
    const surfaces = [
      PALETTE.bgCanvas,
      PALETTE.bgChrome,
      PALETTE.bgElevated,
      PALETTE.bgInset,
    ];
    for (const surface of surfaces) {
      expect(contrastRatio(PALETTE.text, surface)).toBeGreaterThanOrEqual(7);
      expect(contrastRatio(PALETTE.textMuted, surface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(PALETTE.textFaint, surface)).toBeGreaterThanOrEqual(3);
    }
  });
});

describe("palette CSS and brand sync", () => {
  it("publishes the same tokens as CSS variables", () => {
    expect(indexCss).toContain(`--bg-0: ${PALETTE.bgCanvas}`);
    expect(indexCss).toContain(`--bg-canvas: ${PALETTE.bgCanvas}`);
    expect(indexCss).toContain(`--bg-1: ${PALETTE.bgChrome}`);
    expect(indexCss).toContain(`--bg-2: ${PALETTE.bgElevated}`);
    expect(indexCss).toContain(`--bg-inset: ${PALETTE.bgInset}`);
    expect(indexCss).toContain(`--bg-3: ${PALETTE.bgHover}`);
    expect(indexCss).toContain(`--border-subtle: ${PALETTE.borderSubtle}`);
    expect(indexCss).toContain(`--border: ${PALETTE.border}`);
    expect(indexCss).toContain(`--border-strong: ${PALETTE.borderStrong}`);
    expect(indexCss).toContain(`--text: ${PALETTE.text}`);
    expect(indexCss).toContain(`--text-muted: ${PALETTE.textMuted}`);
    expect(indexCss).toContain(`--text-faint: ${PALETTE.textFaint}`);
    expect(indexCss).toContain(`--accent: ${PALETTE.accent}`);
    expect(indexCss).toContain(`--accent-hover: ${PALETTE.accentHover}`);
    expect(indexCss).toContain(`--ok: ${PALETTE.success}`);
    expect(indexCss).toContain(`--warn: ${PALETTE.warning}`);
    expect(indexCss).toContain(`--danger: ${PALETTE.danger}`);
    expect(indexCss).toContain(`--ai: ${PALETTE.ai}`);
    expect(indexCss).not.toContain("#2d72d2");
    expect(indexCss).not.toContain("#0b0f14");
  });

  it("syncs the star-fort mark, favicon, and theme-color to the new tokens", () => {
    const decodedIndex = decodeURIComponent(indexHtml);
    expect(indexHtml).toContain('name="theme-color"');
    expect(indexHtml).toContain(`content="${PALETTE.bgCanvas}"`);
    expect(faviconSvg).toContain(PALETTE.bgCanvas);
    expect(faviconSvg).toContain(PALETTE.accent);
    expect(faviconSvg).toContain(PALETTE.bgElevated);
    expect(decodedIndex).toContain(PALETTE.bgCanvas);
    expect(decodedIndex).toContain(PALETTE.accent);
    expect(decodedIndex).toContain(PALETTE.bgElevated);
    expect(faviconSvg).not.toContain("#2d72d2");
    expect(decodedIndex).not.toContain("#2d72d2");
  });

  it("omits leftover developer-blue hex values from production sources", () => {
    for (const [file, source] of Object.entries(PRODUCTION_SOURCES)) {
      if (file.endsWith(".test.ts") || file.endsWith(".test.tsx")) {
        continue;
      }
      const text = source.toLowerCase();
      for (const hex of LEGACY_HEX) {
        expect(text, `${file} still uses ${hex}`).not.toContain(hex);
      }
    }
  });
});
