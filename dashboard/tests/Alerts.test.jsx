import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeAll, expect, test, vi } from "vitest";

import AlertDetails from "../src/AlertDetails.jsx";
import Alerts from "../src/Alerts.jsx";
import { ALERT_ID, everything, fakeApi } from "./fakeApi.js";

// The pretend browser (jsdom) has no code for opening windows.
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
});

test("filters start again at the first page", async () => {
  const requests = fakeApi(everything);
  render(<Alerts ip="" round={0} onOpen={() => {}} onIpChange={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Older" }));
  expect(await screen.findByText("21 to 40 of 45")).toBeVisible();
  await userEvent.selectOptions(screen.getByLabelText("Level"), "high");
  expect(await screen.findByText("1 to 20 of 45")).toBeVisible();
  expect(requests.at(-1).query).toEqual({ level: "high", offset: "0", limit: "20" });
});

test("an alert can be opened", async () => {
  fakeApi(everything);
  const onOpen = vi.fn();
  render(<Alerts ip="" round={0} onOpen={onOpen} onIpChange={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "SSH brute force" }));
  expect(onOpen).toHaveBeenCalledWith(ALERT_ID);
  expect(screen.getByText("web-1 +1")).toBeVisible();
});

test("details show what is known, and logs only as text", async () => {
  fakeApi(everything);
  render(<AlertDetails id={ALERT_ID} canEdit onChange={() => {}} onClose={() => {}} />);
  expect(await screen.findByText(/<img src=x onerror/)).toBeVisible();
  expect(document.querySelector("img")).toBeNull();
  expect(
    screen.getByText("Nairobi, Kenya (demo place) · AbuseIPDB 90%, 1,500 reports"),
  ).toBeVisible();
  expect(screen.queryByText("Changed account")).toBeNull(); // Empty for this alert
});

test("admin can change the status", async () => {
  const requests = fakeApi(everything);
  const onChange = vi.fn();
  render(<AlertDetails id={ALERT_ID} canEdit onChange={onChange} onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Closed" }));
  expect(requests.at(-1)).toMatchObject({ body: { status: "closed" } });
  expect(screen.getByRole("button", { name: "Closed" })).toHaveAttribute("aria-pressed", "true");
  expect(onChange).toHaveBeenCalledOnce();
});

test("a failed change says so and keeps the old status", async () => {
  fakeApi({ ...everything, [`PATCH /api/alerts/${ALERT_ID}`]: 503 });
  render(<AlertDetails id={ALERT_ID} canEdit onChange={() => {}} onClose={() => {}} />);
  await userEvent.click(await screen.findByRole("button", { name: "Closed" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The status was not changed");
  expect(screen.getByRole("button", { name: "Open" })).toHaveAttribute("aria-pressed", "true");
});

test("viewer can look but not change", async () => {
  fakeApi(everything);
  render(<AlertDetails id={ALERT_ID} canEdit={false} onChange={() => {}} onClose={() => {}} />);
  expect(await screen.findByRole("button", { name: "Closed" })).toBeDisabled();
  expect(screen.getByText("Only admin can change the status")).toBeVisible();
});
