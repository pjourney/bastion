import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import type { ApiClient } from "../../api/client";
import type { BoardSnapshot, InvestigationBoard, Marking } from "../../api/types";
import { ProvenanceBadge } from "../../components/ProvenanceBadge";
import { MarkingPill } from "../../components/MarkingPill";
import { downloadBoardSvg } from "./boardExport";
import {
  addGroupFrame,
  addStickyNote,
  connectDraftNodes,
  draftToPutBody,
  emptyViewport,
  edgeLabelPoint,
  entityIdOf,
  fitViewport,
  moveDraftNode,
  nodeCenter,
  nodeSize,
  nodeSubtitle,
  panViewport,
  rectBorderPoint,
  snapshotToDraft,
  updateGroupFrame,
  updateStickyNote,
  zoomViewport,
  type BoardDraft,
  type BoardTool,
} from "./boardState";

type Props = {
  client: ApiClient;
  caseId: string;
  caseMarking?: Marking;
  selectedEntityId?: string | null;
  onSelectEntity?: (entityId: string | null) => void;
};

const CONTROL = "rounded-[3px] border px-2 py-1 text-[12px]";

export function BoardStudio({
  client,
  caseId,
  caseMarking = "tlp:clear",
  selectedEntityId = null,
  onSelectEntity,
}: Props) {
  const [boards, setBoards] = useState<InvestigationBoard[]>([]);
  const [boardId, setBoardId] = useState<string | null>(null);
  const [draft, setDraft] = useState<BoardDraft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [tool, setTool] = useState<BoardTool>("select");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [connectFromId, setConnectFromId] = useState<string | null>(null);
  const [noteTitle, setNoteTitle] = useState("Analyst note");
  const [noteBody, setNoteBody] = useState("");
  const [connectLabel, setConnectLabel] = useState("related");
  const [frameLabel, setFrameLabel] = useState("Group");
  const canvasRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{
    kind: "pan" | "node";
    nodeId?: string;
    startX: number;
    startY: number;
    originX: number;
    originY: number;
  } | null>(null);

  const loadBoards = useCallback(async () => {
    const listed = await client.listBoards(caseId);
    setBoards(listed);
    return listed;
  }, [caseId, client]);

  const loadBoard = useCallback(
    async (id: string) => {
      const snapshot = await client.getBoard(caseId, id);
      const next = snapshotToDraft(snapshot);
      const shouldFit =
        next.nodes.length > 0 &&
        next.viewport.x === 0 &&
        next.viewport.y === 0 &&
        next.viewport.zoom === 1;
      setDraft(shouldFit ? fitDraft(next) : next);
      setBoardId(id);
      setDirty(false);
      setSelectedNodeId(null);
      setConnectFromId(null);
    },
    [caseId, client],
  );

  useEffect(() => {
    let cancelled = false;
    setBusy(true);
    setError(null);
    loadBoards()
      .then(async (listed) => {
        if (cancelled) {
          return;
        }
        if (listed[0]) {
          await loadBoard(listed[0].id);
        } else {
          setDraft(null);
          setBoardId(null);
        }
      })
      .catch((caught: unknown) => {
        if (!cancelled) {
          setError(caught instanceof Error ? caught.message : "could not load boards");
        }
      })
      .finally(() => {
        if (!cancelled) {
          setBusy(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [loadBoard, loadBoards]);

  const selectedNode = useMemo(
    () => draft?.nodes.find((row) => row.node.id === selectedNodeId) ?? null,
    [draft, selectedNodeId],
  );

  const fitDraft = (next: BoardDraft): BoardDraft => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect || rect.width < 80 || rect.height < 80) {
      return next;
    }
    return { ...next, viewport: fitViewport(next, rect.width, rect.height) };
  };

  const applySnapshot = (snapshot: BoardSnapshot, fit = false): void => {
    const next = snapshotToDraft(snapshot);
    setDraft(fit ? fitDraft(next) : next);
    setDirty(fit);
  };

  const createBoard = async (): Promise<void> => {
    setBusy(true);
    setError(null);
    try {
      const created = await client.createBoard(caseId, {
        title: `Board ${boards.length + 1}`,
        description: "",
      });
      await loadBoards();
      await loadBoard(created.id);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "could not create board");
    } finally {
      setBusy(false);
    }
  };

  const seedBoard = async (): Promise<void> => {
    if (!boardId) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const snapshot = await client.seedBoard(caseId, boardId);
      applySnapshot(snapshot, true);
      await loadBoards();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "auto-layout failed");
    } finally {
      setBusy(false);
    }
  };

  const saveBoard = async (): Promise<void> => {
    if (!boardId || !draft) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const snapshot = await client.putBoard(caseId, boardId, draftToPutBody(draft));
      applySnapshot(snapshot);
      await loadBoards();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "could not save board");
    } finally {
      setBusy(false);
    }
  };

  const selectNode = (rowId: string): void => {
    setSelectedNodeId(rowId);
    const row = draft?.nodes.find((item) => item.node.id === rowId);
    const entityId = row ? entityIdOf(row) : null;
    if (entityId) {
      onSelectEntity?.(entityId);
    }
    if (tool === "connect") {
      if (!connectFromId) {
        setConnectFromId(rowId);
        return;
      }
      if (draft && boardId && connectFromId !== rowId) {
        setDraft(
          connectDraftNodes(
            draft,
            boardId,
            connectFromId,
            rowId,
            connectLabel.trim() || "related",
          ),
        );
        setDirty(true);
      }
      setConnectFromId(null);
      setTool("select");
    }
  };

  const onCanvasPointerDown = (event: PointerEvent<HTMLDivElement>): void => {
    if (!draft) {
      return;
    }
    if (tool === "note" && boardId) {
      const point = canvasPoint(event, draft);
      setDraft(addStickyNote(draft, boardId, noteTitle.trim() || "Analyst note", noteBody, point.x, point.y));
      setDirty(true);
      setTool("select");
      return;
    }
    if (tool === "frame" && boardId) {
      const point = canvasPoint(event, draft);
      setDraft(addGroupFrame(draft, boardId, frameLabel.trim() || "Group", point.x, point.y));
      setDirty(true);
      setTool("select");
      return;
    }
    dragRef.current = {
      kind: "pan",
      startX: event.clientX,
      startY: event.clientY,
      originX: draft.viewport.x,
      originY: draft.viewport.y,
    };
  };

  const onNodePointerDown = (event: PointerEvent<HTMLDivElement>, nodeId: string): void => {
    event.stopPropagation();
    if (!draft) {
      return;
    }
    selectNode(nodeId);
    const row = draft.nodes.find((item) => item.node.id === nodeId);
    if (!row) {
      return;
    }
    dragRef.current = {
      kind: "node",
      nodeId,
      startX: event.clientX,
      startY: event.clientY,
      originX: row.node.x,
      originY: row.node.y,
    };
  };

  const onPointerMove = (event: PointerEvent<HTMLDivElement>): void => {
    const drag = dragRef.current;
    if (!drag || !draft) {
      return;
    }
    const dx = event.clientX - drag.startX;
    const dy = event.clientY - drag.startY;
    if (drag.kind === "pan") {
      setDraft({
        ...draft,
        viewport: panViewport({ ...draft.viewport, x: drag.originX, y: drag.originY }, dx, dy),
      });
      setDirty(true);
      return;
    }
    if (drag.nodeId) {
      setDraft(
        moveDraftNode(
          draft,
          drag.nodeId,
          drag.originX + dx / draft.viewport.zoom,
          drag.originY + dy / draft.viewport.zoom,
        ),
      );
      setDirty(true);
    }
  };

  const onPointerUp = (): void => {
    dragRef.current = null;
  };

  return (
    <div
      className="flex h-full min-h-0 flex-col"
      style={{ background: "var(--bg-canvas)", color: "var(--text)" }}
      data-testid="board-studio"
    >
      <div
        className="flex flex-wrap items-center gap-2 border-b px-3 py-2"
        style={{ borderColor: "var(--border)", background: "var(--bg-chrome)" }}
      >
        <div className="text-[12px] font-semibold">Investigation Board</div>
        <MarkingPill marking={caseMarking} />
        <select
          className={CONTROL}
          style={{ background: "var(--bg-inset)", borderColor: "var(--border)" }}
          value={boardId ?? ""}
          data-testid="board-selector"
          onChange={(event) => {
            const next = event.target.value;
            if (next) {
              void loadBoard(next);
            }
          }}
        >
          <option value="">Select board</option>
          {boards.map((board) => (
            <option key={board.id} value={board.id}>
              {board.title}
            </option>
          ))}
        </select>
        <button
          type="button"
          className={CONTROL}
          style={{ background: "var(--accent-soft)", borderColor: "var(--border)", color: "var(--text)" }}
          data-testid="board-new"
          onClick={() => void createBoard()}
          disabled={busy}
        >
          + New Board
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{ background: "var(--bg-elevated)", borderColor: "var(--border)" }}
          data-testid="board-autolayout"
          onClick={() => void seedBoard()}
          disabled={busy || !boardId}
        >
          Auto-Layout Case
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{
            background: tool === "note" ? "var(--accent-soft)" : "var(--bg-elevated)",
            borderColor: "var(--border)",
          }}
          data-testid="board-add-note"
          onClick={() => setTool("note")}
        >
          Add Note
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{
            background: tool === "frame" ? "var(--accent-soft)" : "var(--bg-elevated)",
            borderColor: "var(--border)",
          }}
          data-testid="board-add-frame"
          onClick={() => setTool("frame")}
        >
          Add Frame
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{
            background: tool === "connect" ? "var(--accent-soft)" : "var(--bg-elevated)",
            borderColor: "var(--border)",
          }}
          data-testid="board-connect"
          onClick={() => {
            setTool("connect");
            setConnectFromId(null);
          }}
        >
          Connect
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{ background: "var(--accent)", borderColor: "var(--accent)", color: "var(--on-accent)" }}
          data-testid="board-save"
          onClick={() => void saveBoard()}
          disabled={busy || !draft}
        >
          Save Board
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{ background: "var(--bg-elevated)", borderColor: "var(--border)" }}
          data-testid="board-export-svg"
          onClick={() => {
            if (draft) {
              downloadBoardSvg(draft, `${draft.title.replaceAll(" ", "-").toLowerCase() || "board"}.svg`);
            }
          }}
          disabled={!draft}
        >
          Export SVG
        </button>
        <button
          type="button"
          className={CONTROL}
          style={{ background: "var(--bg-elevated)", borderColor: "var(--border)" }}
          data-testid="board-fit"
          onClick={() => {
            if (!draft) {
              return;
            }
            setDraft(fitDraft(draft));
            setDirty(true);
          }}
          disabled={!draft}
        >
          Fit
        </button>
        {dirty ? (
          <span className="text-[11px]" style={{ color: "var(--warn)" }} data-testid="board-dirty">
            Unsaved changes
          </span>
        ) : null}
      </div>
      {error ? (
        <div className="px-3 py-2 text-[12px]" style={{ color: "var(--danger)" }} data-testid="board-error">
          {error}
        </div>
      ) : null}
      <div className="flex min-h-0 flex-1">
        <div
          ref={canvasRef}
          className="relative min-h-0 flex-1 overflow-hidden"
          style={{ background: "var(--bg-inset)" }}
          data-testid="board-canvas"
          onPointerDown={onCanvasPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onWheel={(event) => {
            if (!draft) {
              return;
            }
            event.preventDefault();
            const factor = event.deltaY < 0 ? 1.08 : 0.92;
            setDraft({ ...draft, viewport: zoomViewport(draft.viewport, factor) });
            setDirty(true);
          }}
        >
          {!draft ? (
            <div className="p-6 text-[12px]" style={{ color: "var(--text-muted)" }} data-testid="board-empty">
              Create a board, then auto-layout the case or pin entities by hand.
            </div>
          ) : (
            <div
              className="absolute inset-0"
              style={{
                transform: `translate(${draft.viewport.x}px, ${draft.viewport.y}px) scale(${draft.viewport.zoom})`,
                transformOrigin: "0 0",
              }}
            >
              <svg className="pointer-events-none absolute inset-0 h-[4000px] w-[4000px]" data-testid="board-edges">
                {draft.connectors.map((row) => {
                  const from = draft.nodes.find((node) => node.node.id === row.connector.from_node_id);
                  const to = draft.nodes.find((node) => node.node.id === row.connector.to_node_id);
                  if (!from || !to) {
                    return null;
                  }
                  const fromCenter = nodeCenter(from);
                  const toCenter = nodeCenter(to);
                  const start = rectBorderPoint(from, toCenter.x, toCenter.y);
                  const end = rectBorderPoint(to, fromCenter.x, fromCenter.y);
                  const labelPoint = row.connector.label
                    ? edgeLabelPoint(from, to, draft.nodes)
                    : null;
                  const stroke =
                    row.connector.style === "contradicts"
                      ? "var(--danger)"
                      : row.connector.style === "supports"
                        ? "var(--ok)"
                        : "var(--text-muted)";
                  return (
                    <g key={row.connector.id}>
                      <line
                        x1={start.x}
                        y1={start.y}
                        x2={end.x}
                        y2={end.y}
                        stroke={stroke}
                        strokeWidth={1.5}
                        strokeDasharray={
                          row.connector.style === "dashed" || row.connector.style === "contradicts"
                            ? "6 4"
                            : undefined
                        }
                      />
                      {row.connector.label && labelPoint ? (
                        <g>
                          <rect
                            x={labelPoint.x - row.connector.label.length * 3.2 - 4}
                            y={labelPoint.y - 10}
                            width={row.connector.label.length * 6.4 + 8}
                            height={14}
                            rx={2}
                            fill="var(--bg-inset)"
                          />
                          <text
                            x={labelPoint.x}
                            y={labelPoint.y}
                            fill="var(--text-muted)"
                            fontSize="11"
                            textAnchor="middle"
                          >
                            {row.connector.label}
                          </text>
                        </g>
                      ) : null}
                    </g>
                  );
                })}
              </svg>
              {draft.nodes
                .filter((row) => row.node.kind.type === "group_frame")
                .map((row) => {
                  const size = nodeSize(row.node.kind);
                  return (
                    <div
                      key={row.node.id}
                      className="absolute rounded-[3px] border"
                      style={{
                        left: row.node.x,
                        top: row.node.y,
                        width: size.width,
                        height: size.height,
                        borderColor: "var(--border-strong)",
                        background: "var(--accent-selection)",
                      }}
                      data-testid="board-frame"
                      onPointerDown={(event) => onNodePointerDown(event, row.node.id)}
                    >
                      <div className="px-2 py-1 text-[11px] font-semibold">{row.title}</div>
                    </div>
                  );
                })}
              {draft.nodes
                .filter((row) => row.node.kind.type !== "group_frame")
                .map((row) => {
                  const size = nodeSize(row.node.kind);
                  const selected =
                    row.node.id === selectedNodeId ||
                    (selectedEntityId !== null && entityIdOf(row) === selectedEntityId);
                  const isNote = row.node.kind.type === "sticky_note";
                  return (
                    <div
                      key={row.node.id}
                      className="absolute rounded-[3px] border px-2 py-1.5"
                      style={{
                        left: row.node.x,
                        top: row.node.y,
                        width: size.width,
                        height: size.height,
                        background: isNote ? "var(--bg-elevated)" : "var(--bg-chrome)",
                        borderColor: selected ? "var(--accent)" : "var(--border)",
                        boxShadow: selected ? "0 0 0 1px var(--accent)" : "none",
                      }}
                      data-testid={isNote ? "board-note" : "board-card"}
                      onPointerDown={(event) => onNodePointerDown(event, row.node.id)}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <div className="truncate text-[12px] font-semibold">{row.title}</div>
                        <ProvenanceBadge provenance={row.node.provenance} />
                      </div>
                      <div className="truncate text-[10px]" style={{ color: "var(--text-muted)" }}>
                        {nodeSubtitle(row)}
                      </div>
                    </div>
                  );
                })}
            </div>
          )}
        </div>
        <aside
          className="w-[240px] shrink-0 overflow-auto border-l p-3"
          style={{ borderColor: "var(--border)", background: "var(--bg-chrome)" }}
          data-testid="board-inspector"
        >
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
            Analyst note
          </div>
          <input
            className="field mb-2"
            value={noteTitle}
            onChange={(event) => setNoteTitle(event.target.value)}
            data-testid="board-note-title"
          />
          <textarea
            className="field mb-3 min-h-[72px]"
            value={noteBody}
            onChange={(event) => setNoteBody(event.target.value)}
            data-testid="board-note-body"
          />
          {selectedNode?.node.kind.type === "sticky_note" ? (
            <button
              type="button"
              className={CONTROL}
              style={{ background: "var(--bg-elevated)", borderColor: "var(--border)" }}
              data-testid="board-note-apply"
              onClick={() => {
                if (!draft || !selectedNode) {
                  return;
                }
                setDraft(updateStickyNote(draft, selectedNode.node.id, noteTitle, noteBody));
                setDirty(true);
              }}
            >
              Update selected note
            </button>
          ) : (
            <p className="text-[11px]" style={{ color: "var(--text-faint)" }}>
              Choose Add Note, then click the canvas. Notes keep the ANL badge.
            </p>
          )}
          <div className="mt-4 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
            Edge label
          </div>
          <input
            className="field mb-2"
            value={connectLabel}
            onChange={(event) => setConnectLabel(event.target.value)}
            data-testid="board-edge-label"
          />
          <div className="mt-2 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
            Frame label
          </div>
          <input
            className="field mb-2"
            value={frameLabel}
            onChange={(event) => setFrameLabel(event.target.value)}
            data-testid="board-frame-label"
          />
          {selectedNode?.node.kind.type === "group_frame" ? (
            <button
              type="button"
              className={CONTROL}
              style={{ background: "var(--bg-elevated)", borderColor: "var(--border)" }}
              data-testid="board-frame-apply"
              onClick={() => {
                if (!draft || !selectedNode) {
                  return;
                }
                setDraft(updateGroupFrame(draft, selectedNode.node.id, frameLabel.trim() || "Group"));
                setDirty(true);
              }}
            >
              Update selected frame
            </button>
          ) : null}
          <div className="mt-4 text-[11px]" style={{ color: "var(--text-muted)" }}>
            Viewport {draft ? `${draft.viewport.zoom.toFixed(2)}×` : emptyViewport().zoom.toFixed(2)}
          </div>
        </aside>
      </div>
    </div>
  );
}

function canvasPoint(
  event: PointerEvent<HTMLDivElement>,
  draft: BoardDraft,
): { x: number; y: number } {
  const rect = event.currentTarget.getBoundingClientRect();
  return {
    x: (event.clientX - rect.left - draft.viewport.x) / draft.viewport.zoom,
    y: (event.clientY - rect.top - draft.viewport.y) / draft.viewport.zoom,
  };
}
