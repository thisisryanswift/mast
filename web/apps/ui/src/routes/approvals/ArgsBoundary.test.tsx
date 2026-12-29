import { expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { approval, renderWithApi, stubApi } from "@/test/utils";
import { ApprovalCard } from "./ApprovalCard";

// Something that rendering the arguments cannot cope with, whatever it is.
vi.mock("./exactArgs", async (original) => ({
  ...(await original<typeof import("./exactArgs")>()),
  planInitialView: () => {
    throw new RangeError("Maximum call stack size exceeded");
  },
}));

it("a crash while displaying the arguments disables approving and leaves denying", async () => {
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  const api = stubApi({ decideApproval: async () => ({ approval: approval({ status: "denied" }) }) });
  renderWithApi(<ApprovalCard approval={approval()} />, api);
  expect(screen.getByRole("alert")).toHaveTextContent("These arguments could not be displayed");
  const approve = screen.getAllByRole("button", { name: /^(approve once|lease|promote)/i });
  expect(approve).toHaveLength(4);
  for (const button of approve) expect(button).toBeDisabled();
  await userEvent.click(screen.getByRole("button", { name: "Deny" }));
  expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
  log.mockRestore();
});
