import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { LeftRail } from "./LeftRail";
import { groupedViewIds } from "./leftRailGroups";

async function openAllTools(): Promise<ReturnType<typeof userEvent.setup>> {
  const user = userEvent.setup();
  await user.click(screen.getByTestId("rail-mode-all"));
  return user;
}

describe("LeftRail", () => {
  it("shows the Bastion brand mark and Ontology Workbench subtitle", () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    expect(screen.getByText("Bastion")).toBeInTheDocument();
    expect(screen.getByText("Ontology Workbench")).toBeInTheDocument();
    expect(screen.getByTestId("brand-mark")).toBeInTheDocument();
    expect(screen.queryByText(["os", "int"].join("-"))).not.toBeInTheDocument();
  });

  it("defaults to Focused mode with workflows and six core hubs", () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} onOpenWorkflows={() => undefined} />);
    expect(screen.getByTestId("rail-mode-focused")).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("rail-mode-all")).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("rail-workflows")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-overview")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-investigate")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-mapGraph")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-analyze")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-collect")).toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-briefRelease")).toBeInTheDocument();
    expect(screen.getByText("Mission Control / Workspace")).toBeInTheDocument();
    expect(screen.queryByTestId("nav-graph")).not.toBeInTheDocument();
    expect(screen.queryByTestId("rail-group-command")).not.toBeInTheDocument();
    expect(screen.getByTestId("rail-show-all-tools")).toHaveTextContent("Show all 51 tools");
  });

  it("opens the workflow launcher from the Focused rail", async () => {
    const user = userEvent.setup();
    const onOpenWorkflows = vi.fn();
    render(<LeftRail active="workspace" onSelect={() => undefined} onOpenWorkflows={onOpenWorkflows} />);
    await user.click(screen.getByTestId("rail-workflows"));
    expect(onOpenWorkflows).toHaveBeenCalledTimes(1);
  });

  it("selects a core hub primary studio", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    render(<LeftRail active="workspace" onSelect={onSelect} />);
    await user.click(screen.getByTestId("rail-hub-mapGraph"));
    expect(onSelect).toHaveBeenCalledWith("triad");
  });

  it("shows an Active Tool slot for a specialist studio outside the six hubs", () => {
    render(<LeftRail active="graph" onSelect={() => undefined} />);
    expect(screen.getByTestId("rail-active-tool")).toHaveTextContent("Graph");
    expect(screen.getByTestId("nav-graph")).toHaveAttribute("aria-current", "page");
  });

  it("switches to All Tools mode and keeps every studio reachable", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    await openAllTools();
    expect(screen.getByTestId("rail-mode-all")).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("rail-group-command")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-ontology")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-graph")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-temporal")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-analysis")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-governance")).toBeInTheDocument();
    expect(screen.getByText("Command")).toBeInTheDocument();
    expect(screen.getByText("Ontology & Identity")).toBeInTheDocument();
    expect(screen.getByText("Graph & Spatial")).toBeInTheDocument();
    expect(screen.getByText("Temporal & Detection")).toBeInTheDocument();
    expect(screen.getByText("Analysis & Reporting")).toBeInTheDocument();
    expect(screen.getByText("Governance & Collection")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-count-command")).toHaveTextContent("6");
    expect(screen.getByTestId("rail-group-count-governance")).toHaveTextContent("15");
    for (const viewId of groupedViewIds()) {
      expect(screen.getByTestId(`nav-${viewId}`)).toBeInTheDocument();
    }
  });

  it("returns to Focused mode without persisting the rail switch", async () => {
    const user = userEvent.setup();
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    await user.click(screen.getByTestId("rail-mode-all"));
    expect(screen.getByTestId("nav-graph")).toBeInTheDocument();
    await user.click(screen.getByTestId("rail-mode-focused"));
    expect(screen.queryByTestId("nav-graph")).not.toBeInTheDocument();
    expect(screen.getByTestId("rail-hub-overview")).toBeInTheDocument();
  });

  it("opens All Tools from the Focused footer shortcut", async () => {
    const user = userEvent.setup();
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    await user.click(screen.getByTestId("rail-show-all-tools"));
    expect(screen.getByTestId("nav-graph")).toBeInTheDocument();
  });

  it("marks the active studio with aria-current and keeps the proposal badge", async () => {
    render(
      <LeftRail active="proposals" onSelect={() => undefined} pendingProposalCount={4} />,
    );
    expect(screen.getByTestId("rail-active-tool")).toBeInTheDocument();
    expect(screen.getByTestId("nav-proposals")).toHaveAttribute("aria-current", "page");
    expect(screen.getByTestId("rail-proposal-badge")).toHaveTextContent("4");
    await openAllTools();
    expect(screen.getByTestId("nav-proposals")).toHaveAttribute("aria-current", "page");
    expect(screen.getByTestId("nav-workspace")).not.toHaveAttribute("aria-current");
    expect(screen.getByTestId("rail-proposal-badge")).toHaveTextContent("4");
  });

  it("selects a studio when its rail button is clicked", async () => {
    const onSelect = vi.fn();
    render(<LeftRail active="workspace" onSelect={onSelect} />);
    const user = await openAllTools();
    await user.click(screen.getByTestId("nav-graph"));
    expect(onSelect).toHaveBeenCalledWith("graph");
  });

  it("collapses and expands a domain group", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const user = await openAllTools();
    const commandToggle = screen.getByTestId("rail-group-toggle-command");
    expect(commandToggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("nav-workspace")).toBeInTheDocument();
    await user.click(commandToggle);
    expect(commandToggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
    expect(screen.getByTestId("rail-group-active-command")).toBeInTheDocument();
    await user.click(commandToggle);
    expect(commandToggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByTestId("nav-workspace")).toBeInTheDocument();
  });

  it("auto-expands a collapsed group when its studio becomes active", async () => {
    const user = userEvent.setup();
    const { rerender } = render(<LeftRail active="graph" onSelect={() => undefined} />);
    await user.click(screen.getByTestId("rail-mode-all"));
    await user.click(screen.getByTestId("rail-group-toggle-command"));
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
    rerender(<LeftRail active="workspace" onSelect={() => undefined} />);
    expect(screen.getByTestId("nav-workspace")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-toggle-command")).toHaveAttribute("aria-expanded", "true");
  });

  it("filters studios instantly by label and shows a matching count", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const user = await openAllTools();
    await user.type(screen.getByTestId("rail-filter"), "path");
    expect(screen.getByTestId("nav-pathfinding")).toBeInTheDocument();
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
    expect(screen.getByTestId("rail-group-graph")).toBeInTheDocument();
    expect(screen.queryByTestId("rail-group-command")).not.toBeInTheDocument();
    expect(screen.getByTestId("rail-group-count-graph")).toHaveTextContent("1");
    expect(screen.getByTestId("rail-group-toggle-graph")).toHaveAttribute("aria-expanded", "true");
  });

  it("filters by group name and expands matching groups", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const user = await openAllTools();
    await user.click(screen.getByTestId("rail-group-toggle-temporal"));
    expect(screen.queryByTestId("nav-timeline")).not.toBeInTheDocument();
    await user.type(screen.getByTestId("rail-filter"), "Temporal");
    expect(screen.getByTestId("nav-timeline")).toBeInTheDocument();
    expect(screen.getByTestId("nav-temporalReplay")).toBeInTheDocument();
    expect(screen.getByTestId("nav-temporalAnomalies")).toBeInTheDocument();
    expect(screen.getByTestId("nav-snapshots")).toBeInTheDocument();
    expect(screen.getByTestId("rail-group-count-temporal")).toHaveTextContent("4");
  });

  it("shows a clean empty state when the filter matches nothing", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const user = await openAllTools();
    await user.type(screen.getByTestId("rail-filter"), "zzzz-no-studio");
    expect(screen.getByTestId("rail-filter-empty")).toHaveTextContent("No studios match");
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
  });

  it("clears the filter with the clear button and Escape", async () => {
    render(<LeftRail active="workspace" onSelect={() => undefined} />);
    const user = await openAllTools();
    const filter = screen.getByTestId("rail-filter");
    await user.type(filter, "path");
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("rail-filter-clear"));
    expect(filter).toHaveValue("");
    expect(screen.getByTestId("nav-workspace")).toBeInTheDocument();
    await user.type(filter, "ego");
    expect(screen.getByTestId("nav-egoNetwork")).toBeInTheDocument();
    expect(screen.queryByTestId("nav-workspace")).not.toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(filter).toHaveValue("");
    expect(screen.getByTestId("nav-workspace")).toBeInTheDocument();
  });
});
