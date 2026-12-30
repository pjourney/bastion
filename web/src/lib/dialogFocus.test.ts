import { describe, expect, it } from "vitest";
import { listFocusableElements } from "./dialogFocus";

describe("listFocusableElements", () => {
  it("returns enabled buttons and inputs in DOM order", () => {
    const container = document.createElement("div");
    container.innerHTML = `
      <button type="button">One</button>
      <button type="button" disabled>Skip</button>
      <input />
      <a href="#main">Link</a>
    `;
    document.body.append(container);
    const labels = listFocusableElements(container).map((element) => element.textContent || element.tagName);
    expect(labels).toEqual(["One", "INPUT", "Link"]);
    container.remove();
  });
});
