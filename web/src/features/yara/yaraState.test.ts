import { describe, expect, it } from "vitest";
import { formatOffset, hexPairs, toggleIoc, toggleName } from "./yaraState";

describe("yaraState", () => {
  it("formats offsets and hex pairs", () => {
    expect(formatOffset(26)).toBe("0x0000001a");
    expect(hexPairs("4d5a90")).toEqual(["4d", "5a", "90"]);
  });

  it("toggles signature names and IOCs", () => {
    expect(toggleName(["a"], "b")).toEqual(["a", "b"]);
    expect(toggleName(["a", "b"], "a")).toEqual(["b"]);
    const ioc = { kind: "url", value: "http://c2.example.test", source_rule: "" };
    expect(toggleIoc([], ioc)).toEqual([ioc]);
    expect(toggleIoc([ioc], ioc)).toEqual([]);
  });
});
