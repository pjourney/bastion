import { useMemo, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import type { BinaryAnalysisReport, BinaryFunction, Marking } from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import {
  BINARY_TABS,
  bytesToBase64,
  edgeStroke,
  entropyBarWidth,
  filterFunctions,
  filterStrings,
  formatVa,
  layoutCfgBlocks,
  mnemonicTone,
  mitigationLabels,
  promotableStrings,
  stringSelectionKey,
  type BinaryDisasmMode,
  type BinaryTab,
} from "./binaryState";

type Props = {
  client: ApiClient;
  caseId: string;
  caseMarking?: Marking;
};

const CONTROL =
  "rounded-[3px] border border-[var(--border-default)] bg-[var(--bg-inset)] px-2 py-1 text-[12px] text-[var(--text-primary)]";
const MUTED = "text-[var(--text-secondary)]";
const ROW = "border-t border-[var(--border-default)]";

export function BinaryStudio({ client, caseId, caseMarking = "tlp:clear" }: Props) {
  const [report, setReport] = useState<BinaryAnalysisReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<BinaryTab>("disassembly");
  const [mode, setMode] = useState<BinaryDisasmMode>("linear");
  const [functionQuery, setFunctionQuery] = useState("");
  const [stringQuery, setStringQuery] = useState("");
  const [selectedStart, setSelectedStart] = useState<number | null>(null);
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [promoteNote, setPromoteNote] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const selectedFunction = useMemo(() => {
    if (!report) {
      return null;
    }
    if (selectedStart === null) {
      return report.functions[0] ?? null;
    }
    return report.functions.find((item) => item.start_va === selectedStart) ?? report.functions[0] ?? null;
  }, [report, selectedStart]);

  const visibleFunctions = useMemo(
    () => filterFunctions(report?.functions ?? [], functionQuery),
    [functionQuery, report],
  );
  const visibleStrings = useMemo(
    () => filterStrings(report?.strings ?? [], stringQuery),
    [report, stringQuery],
  );

  async function analyze(body: {
    filename?: string;
    content_base64?: string;
    use_sample?: boolean;
  }): Promise<void> {
    setBusy(true);
    setError(null);
    setPromoteNote(null);
    try {
      const next = await client.analyzeBinary(caseId, body);
      setReport(next);
      setSelectedStart(next.functions[0]?.start_va ?? null);
      setSelectedKeys([]);
      setTab("disassembly");
      setMode("linear");
    } catch (caught) {
      setReport(null);
      setError(caught instanceof Error ? caught.message : "binary analysis failed");
    } finally {
      setBusy(false);
    }
  }

  async function onFile(file: File): Promise<void> {
    const buffer = await file.arrayBuffer();
    await analyze({
      filename: file.name,
      content_base64: bytesToBase64(new Uint8Array(buffer)),
    });
  }

  async function promoteSelected(): Promise<void> {
    if (!report) {
      return;
    }
    const chosen = promotableStrings(report.strings).filter((item) =>
      selectedKeys.includes(stringSelectionKey(item)),
    );
    const iocs = chosen.map((item) => ({
      kind: item.ioc_kind ?? "",
      value: item.value,
    }));
    iocs.push({ kind: "sha256", value: report.sha256 });
    setBusy(true);
    setError(null);
    try {
      const result = await client.promoteBinaryIocs(caseId, {
        binary_sha256: report.sha256,
        iocs,
      });
      setPromoteNote(`Promoted ${result.promoted.length} objects with ${result.provenance} provenance`);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "promotion failed");
    } finally {
      setBusy(false);
    }
  }

  function jumpToVa(target: number | null): void {
    if (!report || target === null) {
      return;
    }
    const match = report.functions.find((item) => item.start_va === target);
    if (match) {
      setSelectedStart(match.start_va);
      setTab("disassembly");
    }
  }

  return (
    <div
      className="flex h-full min-h-0 flex-col bg-[var(--bg-canvas)] text-[12px] text-[var(--text-primary)]"
      data-testid="binary-studio"
    >
      <header className="flex flex-wrap items-center gap-2 border-b border-[var(--border-default)] bg-[var(--bg-surface)] px-3 py-2">
        <h1 className="text-[14px] font-semibold">Binary Analysis</h1>
        <MarkingPill marking={caseMarking} />
        <button
          type="button"
          className={CONTROL}
          data-testid="binary-load-sample"
          disabled={busy}
          onClick={() => {
            void analyze({ use_sample: true });
          }}
        >
          Load Sample Binary
        </button>
        <button
          type="button"
          className={CONTROL}
          disabled={busy}
          onClick={() => fileInput.current?.click()}
        >
          Upload binary
        </button>
        <input
          ref={fileInput}
          className="hidden"
          type="file"
          data-testid="binary-file-input"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) {
              void onFile(file);
            }
          }}
         aria-label="Binary file input" />
        <label
          className="rounded-[3px] border border-dashed border-[var(--border-default)] px-2 py-1 text-[11px] text-[var(--text-secondary)]"
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            const file = event.dataTransfer.files[0];
            if (file) {
              void onFile(file);
            }
          }}
        >
          Drop binary
        </label>
        {report ? (
          <div className="flex flex-wrap items-center gap-1" data-testid="binary-header-badges">
            <Badge text={report.format} />
            <Badge text={report.architecture} />
            <Badge text={report.sha256.slice(0, 12)} />
            {mitigationLabels(report).map((label) => (
              <Badge key={label} text={label} />
            ))}
            {report.truncated ? <Badge text="truncated" /> : null}
          </div>
        ) : null}
      </header>
      <div className="flex gap-1 border-b border-[var(--border-default)] bg-[var(--bg-surface)] px-3 py-1">
        {BINARY_TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            data-testid={`binary-tab-${item.id}`}
            className={`rounded-[3px] px-2 py-1 ${
              tab === item.id
                ? "bg-[var(--accent-fill)] font-semibold text-[var(--on-accent)]"
                : "text-[var(--text-secondary)]"
            }`}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>
      {error ? <p className="px-3 py-2 text-[var(--danger)]">{error}</p> : null}
      {promoteNote ? <p className="px-3 py-2 text-[var(--ok)]">{promoteNote}</p> : null}
      {!report ? (
        <p className="px-3 py-6 text-[var(--text-secondary)]">
          Load the built-in ELF64 sample or drop a binary. Inspection is offline and never executes the artifact.
        </p>
      ) : (
        <div className="flex min-h-0 flex-1">
          <aside
            className="flex w-64 shrink-0 flex-col border-r border-[var(--border-default)] bg-[var(--bg-surface)]"
            data-testid="binary-functions"
          >
            <div className="border-b border-[var(--border-default)] px-2 py-2 font-semibold">Functions & Symbols</div>
            <input
              className={`${CONTROL} mx-2 mt-2`}
              placeholder="Filter functions"
              value={functionQuery}
              onChange={(event) => setFunctionQuery(event.target.value)}
              data-testid="binary-function-filter"
             aria-label="Binary function filter" />
            <ul className="min-h-0 flex-1 overflow-auto">
              {visibleFunctions.map((item) => (
                <li key={`${item.name}:${item.start_va}`}>
                  <button
                    type="button"
                    className={`flex w-full flex-col px-2 py-1 text-left ${
                      selectedFunction?.start_va === item.start_va ? "bg-[var(--accent-soft)]" : ""
                    }`}
                    onClick={() => {
                      setSelectedStart(item.start_va);
                      setTab("disassembly");
                    }}
                  >
                    <span className="font-medium">{item.name}</span>
                    <span className="font-mono text-[11px] text-[var(--text-secondary)]">
                      {formatVa(item.start_va)} · {item.size} B · {item.xref_count} xrefs
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </aside>
          <main className="min-h-0 flex-1 overflow-auto bg-[var(--bg-canvas)] p-3">
            {tab === "disassembly" ? (
              <DisassemblyPane
                functionItem={selectedFunction}
                mode={mode}
                onMode={setMode}
                onJump={jumpToVa}
              />
            ) : null}
            {tab === "sections" ? <SectionsPane report={report} /> : null}
            {tab === "imports" ? <ImportsPane report={report} /> : null}
            {tab === "strings" ? (
              <StringsPane
                strings={visibleStrings}
                query={stringQuery}
                onQuery={setStringQuery}
                selectedKeys={selectedKeys}
                onToggle={(key) => {
                  setSelectedKeys((current) =>
                    current.includes(key) ? current.filter((item) => item !== key) : [...current, key],
                  );
                }}
                onPromote={() => {
                  void promoteSelected();
                }}
                busy={busy}
              />
            ) : null}
            {tab === "hex" ? (
              <pre
                className="whitespace-pre-wrap break-all rounded-[3px] border border-[var(--border-default)] bg-[var(--bg-inset)] p-2 font-mono text-[11px] text-[var(--text-primary)]"
                data-testid="binary-hex"
              >
                {report.hex_preview}
              </pre>
            ) : null}
          </main>
        </div>
      )}
    </div>
  );
}

function Badge({ text }: { text: string }) {
  return (
    <span className="rounded-[3px] bg-[var(--bg-inset)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-primary)]">
      {text}
    </span>
  );
}

function DisassemblyPane({
  functionItem,
  mode,
  onMode,
  onJump,
}: {
  functionItem: BinaryFunction | null;
  mode: BinaryDisasmMode;
  onMode: (mode: BinaryDisasmMode) => void;
  onJump: (target: number | null) => void;
}) {
  if (!functionItem) {
    return <p>No functions recovered.</p>;
  }
  const layout = layoutCfgBlocks(functionItem);
  const last = layout[layout.length - 1];
  const height = last ? last.y + last.height + 24 : 120;
  return (
    <div data-testid="binary-disassembly">
      <div className="mb-2 flex items-center gap-2">
        <span className="font-semibold">{functionItem.name}</span>
        <span className={`font-mono ${MUTED}`}>{formatVa(functionItem.start_va)}</span>
        <button type="button" className={CONTROL} onClick={() => onMode("linear")}>
          Linear Disassembly
        </button>
        <button type="button" className={CONTROL} data-testid="binary-cfg-toggle" onClick={() => onMode("cfg")}>
          Basic-Block CFG
        </button>
      </div>
      {mode === "linear" ? (
        <table className="w-full border-collapse font-mono text-[11px]">
          <thead>
            <tr>
              <th className="px-1 py-1 text-left">VA</th>
              <th className="px-1 py-1 text-left">Bytes</th>
              <th className="px-1 py-1 text-left">Mnemonic</th>
              <th className="px-1 py-1 text-left">Operands</th>
              <th className="px-1 py-1 text-left">Target</th>
            </tr>
          </thead>
          <tbody>
            {functionItem.instructions.map((insn) => (
              <tr key={insn.va} className="border-b border-[var(--border-default)]">
                <td className={`px-1 py-0.5 ${MUTED}`}>{formatVa(insn.va)}</td>
                <td className={`px-1 py-0.5 ${MUTED}`}>{insn.hex_bytes}</td>
                <td className={`px-1 py-0.5 ${mnemonicTone(insn.mnemonic)}`}>{insn.mnemonic}</td>
                <td className="px-1 py-0.5">{insn.operands}</td>
                <td className="px-1 py-0.5">
                  {insn.branch_target_va !== null ? (
                    <button
                      type="button"
                      className="text-[var(--accent-text)]"
                      onClick={() => onJump(insn.branch_target_va)}
                    >
                      {formatVa(insn.branch_target_va)}
                    </button>
                  ) : (
                    insn.comment
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <svg
          data-testid="binary-cfg"
          width="520"
          height={height}
          role="img"
          aria-label="Basic block control flow graph"
        >
          {functionItem.basic_blocks.flatMap((block) => {
            const source = layout.find((node) => node.id === block.id);
            if (!source) {
              return [];
            }
            return block.successors.map((edge) => {
              const target = layout.find((node) => node.id === edge.target_block_id);
              if (!target) {
                return null;
              }
              const x1 = source.x + source.width / 2;
              const y1 = source.y + source.height;
              const x2 = target.x + target.width / 2;
              const y2 = target.y;
              return (
                <line
                  key={`${block.id}:${edge.kind}:${edge.target_block_id}`}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={edgeStroke(edge.kind)}
                  strokeWidth={2}
                />
              );
            });
          })}
          {functionItem.basic_blocks.map((block) => {
            const node = layout.find((item) => item.id === block.id);
            if (!node) {
              return null;
            }
            const preview = block.instructions
              .slice(0, 3)
              .map((insn) => `${insn.mnemonic} ${insn.operands}`)
              .join(" · ");
            return (
              <g key={block.id}>
                <rect
                  x={node.x}
                  y={node.y}
                  width={node.width}
                  height={node.height}
                  rx={3}
                  fill="var(--bg-surface)"
                  stroke="var(--border-default)"
                />
                <text x={node.x + 8} y={node.y + 16} fontSize={11} fill="var(--text-primary)">
                  {block.id} {formatVa(block.start_va)}
                </text>
                <text x={node.x + 8} y={node.y + 36} fontSize={10} fill="var(--text-secondary)">
                  {preview.slice(0, 42)}
                </text>
              </g>
            );
          })}
        </svg>
      )}
    </div>
  );
}

function SectionsPane({ report }: { report: BinaryAnalysisReport }) {
  return (
    <table className="w-full border-collapse text-[11px]" data-testid="binary-sections">
      <thead>
        <tr className="text-left text-[var(--text-secondary)]">
          <th className="px-1 py-1">Section</th>
          <th className="px-1 py-1">VA</th>
          <th className="px-1 py-1">Raw</th>
          <th className="px-1 py-1">Virtual</th>
          <th className="px-1 py-1">Perms</th>
          <th className="px-1 py-1">Entropy</th>
          <th className="px-1 py-1">Flags</th>
        </tr>
      </thead>
      <tbody>
        {report.sections.map((section) => (
          <tr key={`${section.name}:${section.virtual_address}`} className={ROW}>
            <td className="px-1 py-1 font-mono">{section.name}</td>
            <td className="px-1 py-1 font-mono">{formatVa(section.virtual_address)}</td>
            <td className="px-1 py-1">{section.raw_size}</td>
            <td className="px-1 py-1">{section.virtual_size}</td>
            <td className="px-1 py-1 font-mono">{section.permissions}</td>
            <td className="px-1 py-1">
              <div className="flex items-center gap-1">
                <span>{section.entropy.toFixed(2)}</span>
                <span className="inline-block h-1.5 w-16 bg-[var(--bg-inset)]">
                  <span
                    className="block h-1.5 bg-[var(--accent)]"
                    style={{ width: `${entropyBarWidth(section.entropy)}%` }}
                  />
                </span>
              </div>
            </td>
            <td className="px-1 py-1">
              {section.writable_executable ? "WX " : ""}
              {section.packed_suspect ? "packed" : ""}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ImportsPane({ report }: { report: BinaryAnalysisReport }) {
  return (
    <div data-testid="binary-imports" className="grid gap-3">
      <table className="w-full border-collapse text-[11px]">
        <thead>
          <tr className="text-left text-[var(--text-secondary)]">
            <th className="px-1 py-1">Library</th>
            <th className="px-1 py-1">Symbol</th>
            <th className="px-1 py-1">Capabilities</th>
          </tr>
        </thead>
        <tbody>
          {report.imports.map((item) => (
            <tr key={`${item.library}:${item.symbol}`} className={ROW}>
              <td className="px-1 py-1">{item.library}</td>
              <td className="px-1 py-1 font-mono">{item.symbol}</td>
              <td className="px-1 py-1">{item.capabilities.join(", ")}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="w-full border-collapse text-[11px]">
        <thead>
          <tr className="text-left text-[var(--text-secondary)]">
            <th className="px-1 py-1">Export</th>
            <th className="px-1 py-1">VA</th>
          </tr>
        </thead>
        <tbody>
          {report.exports.map((item) => (
            <tr key={item.symbol} className={ROW}>
              <td className="px-1 py-1 font-mono">{item.symbol}</td>
              <td className="px-1 py-1 font-mono">{formatVa(item.virtual_address)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function StringsPane({
  strings,
  query,
  onQuery,
  selectedKeys,
  onToggle,
  onPromote,
  busy,
}: {
  strings: BinaryAnalysisReport["strings"];
  query: string;
  onQuery: (value: string) => void;
  selectedKeys: string[];
  onToggle: (key: string) => void;
  onPromote: () => void;
  busy: boolean;
}) {
  return (
    <div data-testid="binary-strings">
      <div className="mb-2 flex gap-2">
        <input
          className={CONTROL}
          value={query}
          placeholder="Filter strings and IOCs"
          onChange={(event) => onQuery(event.target.value)}
         aria-label="Filter strings and IOCs" />
        <button
          type="button"
          className={CONTROL}
          data-testid="binary-promote"
          disabled={busy || selectedKeys.length === 0}
          onClick={onPromote}
        >
          Promote Selected to Case (EXT)
        </button>
      </div>
      <table className="w-full border-collapse text-[11px]">
        <thead>
          <tr>
            <th className="px-1 py-1 text-left">Select</th>
            <th className="px-1 py-1 text-left">Encoding</th>
            <th className="px-1 py-1 text-left">Kind</th>
            <th className="px-1 py-1 text-left">Value</th>
          </tr>
        </thead>
        <tbody>
          {strings.map((item) => {
            const key = stringSelectionKey(item);
            const canPromote = item.ioc_kind !== null && ["url", "ip", "domain"].includes(item.ioc_kind);
            return (
              <tr key={key} className={ROW}>
                <td className="px-1 py-1">
                  {canPromote ? (
                    <input
                      type="checkbox"
                      checked={selectedKeys.includes(key)}
                      onChange={() => onToggle(key)}
                      aria-label={`Select string ${item.value}`}
                    />
                  ) : null}
                </td>
                <td className="px-1 py-1 font-mono">{item.encoding}</td>
                <td className="px-1 py-1">{item.ioc_kind ?? ""}</td>
                <td className="px-1 py-1 font-mono">{item.value}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
