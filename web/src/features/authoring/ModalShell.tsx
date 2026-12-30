import { useRef, type ReactNode } from "react";
import { useDialogFocus } from "../../lib/dialogFocus";

type Props = {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  testId: string;
};

export function ModalShell({ open, title, onClose, children, testId }: Props) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  useDialogFocus({
    open,
    containerRef: dialogRef,
    onClose,
    initialFocusRef: closeRef,
  });

  if (!open) {
    return null;
  }

  return (
    <div
      className="overlay-backdrop fixed inset-0 z-50 flex items-start justify-center p-4 pt-[12vh]"
      onClick={onClose}
      data-testid={testId}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="overlay-panel w-full max-w-lg rounded-[4px] border shadow-lg animate-rise"
        style={{ borderColor: "var(--border-strong)", background: "var(--bg-1)" }}
        data-testid={`${testId}-panel`}
        onClick={(event) => event.stopPropagation()}
      >
        <div
          className="flex items-center justify-between border-b px-3 py-2"
          style={{ borderColor: "var(--border)" }}
        >
          <h2 className="text-[13px] font-semibold">{title}</h2>
          <button
            ref={closeRef}
            type="button"
            className="rounded-[3px] border px-2 py-0.5 text-[11px]"
            style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
            onClick={onClose}
            data-testid={`${testId}-close`}
          >
            Esc
          </button>
        </div>
        <div className="p-3">{children}</div>
      </div>
    </div>
  );
}
