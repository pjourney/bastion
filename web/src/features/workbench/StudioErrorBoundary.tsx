import { Component, type ErrorInfo, type ReactNode } from "react";

type Props = {
  studioLabel: string;
  resetKey: string;
  onRetry: () => void;
  children: ReactNode;
};

type State = {
  error: Error | null;
};

export class StudioErrorBoundary extends Component<Props, State> {
  public override state: State = { error: null };

  public static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  public override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Studio chunk failed to load", error, info.componentStack);
  }

  public override componentDidUpdate(prevProps: Props): void {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  public override render(): ReactNode {
    if (!this.state.error) {
      return this.props.children;
    }
    return (
      <div
        className="flex h-full min-h-[12rem] flex-col items-center justify-center gap-3 px-6 text-center"
        style={{ background: "var(--bg-canvas)", color: "var(--text-muted)" }}
        data-testid="studio-load-error"
        role="alert"
      >
        <div className="text-[13px] font-medium" style={{ color: "var(--text)" }}>
          Could not load {this.props.studioLabel}
        </div>
        <p className="max-w-md text-[12px]">
          The studio bundle failed to download. Check the local server and retry.
        </p>
        <button
          type="button"
          className="rounded-[3px] border px-3 py-1.5 text-[12px]"
          style={{ borderColor: "var(--accent)", color: "var(--accent-text)" }}
          data-testid="studio-load-retry"
          onClick={() => {
            this.setState({ error: null });
            this.props.onRetry();
          }}
        >
          Retry
        </button>
      </div>
    );
  }
}
