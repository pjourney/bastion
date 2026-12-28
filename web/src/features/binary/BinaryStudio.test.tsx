import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { BinaryAnalysisReport } from "../../api/types";
import { BinaryStudio } from "./BinaryStudio";

function reportFixture(): BinaryAnalysisReport {
  return {
    filename: "bastion-sample-elf64",
    size_bytes: 1024,
    truncated: false,
    format: "ELF",
    architecture: "x86_64",
    bits: 64,
    entry_point_va: 0x400100,
    sha256: "a".repeat(64),
    md5: "b".repeat(32),
    mitigations: {
      nx_dep: true,
      pie_aslr: true,
      relro: true,
      stack_canary: true,
      signed_or_cert_table: false,
    },
    sections: [
      {
        name: ".text",
        virtual_address: 0x400100,
        raw_size: 40,
        virtual_size: 40,
        permissions: "RX",
        writable_executable: false,
        entropy: 4.2,
        packed_suspect: false,
      },
    ],
    imports: [
      {
        library: "libc.so.6",
        symbol: "connect",
        capabilities: ["network"],
        virtual_address: null,
      },
    ],
    exports: [],
    strings: [
      {
        offset: 80,
        encoding: "ascii",
        value: "https://telemetry.example.invalid/beacon",
        ioc_kind: "url",
        virtual_address: 0x400200,
      },
    ],
    functions: [
      {
        name: "_start",
        start_va: 0x400100,
        size: 40,
        xref_count: 0,
        instructions: [
          {
            va: 0x400100,
            hex_bytes: "83f800",
            mnemonic: "cmp",
            operands: "eax, 0",
            comment: "",
            branch_target_va: null,
          },
          {
            va: 0x400103,
            hex_bytes: "7408",
            mnemonic: "je",
            operands: "0x40010d",
            comment: "",
            branch_target_va: 0x40010d,
          },
        ],
        basic_blocks: [
          {
            id: "bb0",
            start_va: 0x400100,
            end_va: 0x400105,
            instructions: [],
            successors: [
              { target_block_id: "bb1", target_va: 0x40010d, kind: "conditional_true" },
              { target_block_id: "bb2", target_va: 0x400105, kind: "conditional_false" },
            ],
          },
          {
            id: "bb1",
            start_va: 0x40010d,
            end_va: 0x400112,
            instructions: [],
            successors: [],
          },
          {
            id: "bb2",
            start_va: 0x400105,
            end_va: 0x40010d,
            instructions: [],
            successors: [],
          },
        ],
      },
    ],
    xrefs: [],
    hex_preview: "7f454c46",
    notes: [],
  };
}

describe("BinaryStudio", () => {
  it("loads the sample, shows functions, and opens the CFG", async () => {
    const user = userEvent.setup();
    const analyzeBinary = vi.fn(async () => reportFixture());
    const promoteBinaryIocs = vi.fn(async () => ({
      binary_sha256: "a".repeat(64),
      provenance: "EXT",
      marking: "tlp:clear",
      promoted: [],
      audit_hash: "c".repeat(64),
    }));
    const client = { analyzeBinary, promoteBinaryIocs } as unknown as ApiClient;
    render(<BinaryStudio client={client} caseId="case-1" caseMarking="tlp:clear" />);
    await user.click(screen.getByTestId("binary-load-sample"));
    await waitFor(() => expect(analyzeBinary).toHaveBeenCalled());
    expect(screen.getByTestId("binary-functions")).toHaveTextContent("_start");
    expect(screen.getByTestId("binary-header-badges")).toHaveTextContent("ELF");
    expect(screen.getByTestId("binary-disassembly")).toHaveTextContent("cmp");
    await user.click(screen.getByTestId("binary-cfg-toggle"));
    expect(screen.getByTestId("binary-cfg")).toBeInTheDocument();
    await user.click(screen.getByTestId("binary-tab-strings"));
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByTestId("binary-promote"));
    await waitFor(() => expect(promoteBinaryIocs).toHaveBeenCalled());
    expect(screen.getByText(/EXT provenance/)).toBeInTheDocument();
  });
});
