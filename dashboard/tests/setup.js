import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

// The pretend browser (jsdom) cannot measure, so charts would have no size.
Object.defineProperties(HTMLElement.prototype, {
  clientWidth: { value: 800 },
  clientHeight: { value: 220 },
});
globalThis.ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};
