import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { StudioErrorBoundary } from "./StudioErrorBoundary";
import { StudioLoadingState } from "./StudioLoadingState";

function Boom(): never {
  throw new Error("chunk failed");
}

describe("studio load UI", () => {
  it("shows a charcoal loading state for the active studio", () => {
    render(<StudioLoadingState label="Graph" />);
    expect(screen.getByTestId("studio-loading")).toHaveTextContent("Loading Graph…");
  });

  it("offers retry after a studio chunk fails", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    render(
      <StudioErrorBoundary studioLabel="Geo Map" resetKey="map:0" onRetry={onRetry}>
        <Boom />
      </StudioErrorBoundary>,
    );
    expect(screen.getByTestId("studio-load-error")).toHaveTextContent("Could not load Geo Map");
    await user.click(screen.getByTestId("studio-load-retry"));
    expect(onRetry).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });
});
