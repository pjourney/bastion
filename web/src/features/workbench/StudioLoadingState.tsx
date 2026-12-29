type Props = {
  label: string;
};

export function StudioLoadingState({ label }: Props) {
  return (
    <div
      className="flex h-full min-h-[12rem] flex-col items-center justify-center gap-3 px-6"
      style={{ background: "var(--bg-canvas)", color: "var(--text-muted)" }}
      data-testid="studio-loading"
      role="status"
      aria-live="polite"
    >
      <div
        className="h-5 w-5 animate-spin rounded-full border-2"
        style={{ borderColor: "var(--border)", borderTopColor: "var(--accent)" }}
        aria-hidden="true"
      />
      <div className="text-[12px]">Loading {label}…</div>
    </div>
  );
}
