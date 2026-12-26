import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom has no 2D canvas; it logs "not implemented" on every call. Return null quietly instead.
HTMLCanvasElement.prototype.getContext = () => null;

afterEach(() => cleanup());
