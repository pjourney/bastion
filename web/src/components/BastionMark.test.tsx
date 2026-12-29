import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import faviconSvg from "../../public/favicon.svg?raw";
import indexHtml from "../../index.html?raw";
import {
  BASTION_CITADEL_PATH,
  BASTION_COURTYARD_PATH,
  BASTION_FORT_OUTER_PATH,
  BASTION_KEEP_PATH,
  BastionMark,
} from "./BastionMark";
import { LeftRail } from "./LeftRail";

const RETIRED_SHIELD_PATH = "M16 2.6 27.4 7.5v8.4c0 6.7-4.7 11.8-11.4 13.6C9.3 27.7 4.6 22.6 4.6 15.9V7.5L16 2.6Z";
const FORT_PATHS = [
  BASTION_FORT_OUTER_PATH,
  BASTION_COURTYARD_PATH,
  BASTION_CITADEL_PATH,
  BASTION_KEEP_PATH,
];

describe("BastionMark", () => {
  it("renders an accessible decorative star-fort mark", () => {
    const { container } = render(<BastionMark />);
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg).toHaveAttribute("focusable", "false");
    expect(svg).toHaveAttribute("viewBox", "0 0 32 32");
    expect(svg).toHaveAttribute("width", "28");
    expect(svg).toHaveAttribute("height", "28");
    expect(svg?.querySelector("rect")).toHaveAttribute("fill", "#0c0e12");
    expect(svg?.querySelector("rect")).toHaveAttribute("rx", "3");
  });

  it("draws a five-bastion fort with courtyard and citadel in the Bastion palette", () => {
    const { container } = render(<BastionMark size={32} />);
    const svg = container.querySelector("svg");
    const paths = Array.from(svg?.querySelectorAll("path") ?? []);
    expect(svg).toHaveAttribute("width", "32");
    expect(paths).toHaveLength(4);
    expect(paths[0]).toHaveAttribute("d", BASTION_FORT_OUTER_PATH);
    expect(paths[0]).toHaveAttribute("fill", "#4e80bd");
    expect(paths[1]).toHaveAttribute("d", BASTION_COURTYARD_PATH);
    expect(paths[1]).toHaveAttribute("fill", "#161a22");
    expect(paths[2]).toHaveAttribute("d", BASTION_CITADEL_PATH);
    expect(paths[2]).toHaveAttribute("fill", "#4e80bd");
    expect(paths[3]).toHaveAttribute("d", BASTION_KEEP_PATH);
    expect(paths[3]).toHaveAttribute("fill", "#161a22");
    expect(container.innerHTML).not.toContain(RETIRED_SHIELD_PATH);
    expect(container.innerHTML).not.toContain("dangerouslySetInnerHTML");
  });

  it("keeps the left-rail brand mark on the shared star-fort geometry", () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const brandMark = screen.getByTestId("brand-mark");
    const svg = brandMark.querySelector("svg");
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg?.querySelector("path")).toHaveAttribute("d", BASTION_FORT_OUTER_PATH);
  });

  it("syncs favicon.svg and the index data-URI to the same fort paths", () => {
    const decodedIndex = decodeURIComponent(indexHtml);
    for (const path of FORT_PATHS) {
      expect(faviconSvg).toContain(path);
      expect(decodedIndex).toContain(path);
    }
    expect(faviconSvg).toContain('aria-label="Bastion"');
    expect(faviconSvg).not.toContain(RETIRED_SHIELD_PATH);
    expect(decodedIndex).not.toContain(RETIRED_SHIELD_PATH);
    expect(faviconSvg).not.toContain(["os", "int"].join("-"));
    expect(faviconSvg).toContain("#0c0e12");
    expect(faviconSvg).toContain("#4e80bd");
    expect(faviconSvg).toContain("#161a22");
    expect(decodeURIComponent(indexHtml)).toContain("#0c0e12");
    expect(indexHtml).toContain('name="theme-color"');
  });
});
