import { describe, expect, it } from "vitest";
import type { BinaryFunction, BinaryString } from "../../api/types";
import {
  bytesToBase64,
  edgeStroke,
  filterFunctions,
  filterStrings,
  formatVa,
  layoutCfgBlocks,
  mnemonicTone,
  promotableStrings,
} from "./binaryState";

const functions: BinaryFunction[] = [
  {
    name: "_start",
    start_va: 0x400100,
    size: 40,
    xref_count: 1,
    instructions: [],
    basic_blocks: [
      {
        id: "bb0",
        start_va: 0x400100,
        end_va: 0x400108,
        instructions: [],
        successors: [{ target_block_id: "bb1", target_va: 0x400108, kind: "conditional_true" }],
      },
      {
        id: "bb1",
        start_va: 0x400108,
        end_va: 0x400110,
        instructions: [],
        successors: [],
      },
    ],
  },
  {
    name: "beacon",
    start_va: 0x400120,
    size: 12,
    xref_count: 2,
    instructions: [],
    basic_blocks: [],
  },
];

const strings: BinaryString[] = [
  {
    offset: 10,
    encoding: "ascii",
    value: "https://telemetry.example.invalid/beacon",
    ioc_kind: "url",
    virtual_address: 0x400200,
  },
  {
    offset: 52,
    encoding: "ascii",
    value: "198.51.100.42",
    ioc_kind: "ip",
    virtual_address: 0x40022a,
  },
  {
    offset: 70,
    encoding: "ascii",
    value: "plain",
    ioc_kind: null,
    virtual_address: null,
  },
];

describe("binaryState", () => {
  it("filters functions and strings deterministically", () => {
    expect(filterFunctions(functions, "BEACON").map((item) => item.name)).toEqual(["beacon"]);
    expect(filterStrings(strings, "198.51").map((item) => item.value)).toEqual(["198.51.100.42"]);
    expect(promotableStrings(strings)).toHaveLength(2);
  });

  it("formats addresses and colors branch mnemonics", () => {
    expect(formatVa(0x400100)).toBe("0x00400100");
    expect(mnemonicTone("call")).toContain("var(--accent-text)");
    expect(mnemonicTone("je")).toContain("var(--warn)");
    expect(edgeStroke("conditional_true")).toBe("var(--ok)");
    expect(edgeStroke("conditional_false")).toBe("var(--danger)");
    expect(edgeStroke("unconditional")).toBe("var(--accent)");
  });

  it("lays out CFG blocks in source order without randomness", () => {
    const layout = layoutCfgBlocks(functions[0] ?? null);
    expect(layout.map((node) => node.id)).toEqual(["bb0", "bb1"]);
    expect(layout[1]?.y ?? 0).toBeGreaterThan(layout[0]?.y ?? 0);
    expect(bytesToBase64(new Uint8Array([77, 90]))).toBe("TVo=");
  });
});
