import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";

import Dashboard from "../src/Dashboard.jsx";
import { groupByPlace } from "../src/SourceMap.jsx";
import Timeline from "../src/Timeline.jsx";
import { admin, emptyStats, everything, fakeApi, sources } from "./fakeApi.js";

const card = (title) => screen.getByRole("heading", { name: title }).closest("section");
const tile = (name) => screen.getByText(name, { selector: "dt" }).nextSibling;

async function open(answers = everything) {
  const requests = fakeApi(answers);
  render(<Dashboard user={admin} onLogOut={() => {}} />);
  await screen.findByRole("heading", { name: "Alert timeline" });
  return requests;
}

test("the numbers at the top", async () => {
  await open();
  expect(tile("Alerts")).toHaveTextContent("7");
  expect(tile("Open alerts")).toHaveTextContent("6");
  expect(tile("High or critical")).toHaveTextContent("5");
  expect(tile("Events checked")).toHaveTextContent("1,234");
});

test("the timeline draws a block for each level at each time", async () => {
  await open();
  const timeline = card("Alert timeline");
  expect(timeline.querySelectorAll(".recharts-bar-rectangle path").length).toBe(3);
  const rows = within(timeline).getAllByRole("row", { hidden: true });
  expect(rows.map((row) => [...row.cells].slice(1).map((cell) => cell.textContent))).toEqual([
    ["Low", "Medium", "High", "Critical"],
    ["0", "2", "4", "0"],
    ["0", "0", "0", "1"],
  ]);
});

test("every label on the timeline belongs to its own bar", () => {
  const bars = Array.from({ length: 60 }, (_, hour) => ({
    start: new Date(Date.UTC(2026, 11, 22, hour)).toISOString(),
    levels: { low: 1 },
  }));
  const { container } = render(<Timeline bars={bars} />);
  const labels = [...container.querySelectorAll(".recharts-xAxis-tick-labels text")];
  // There is no room for all 60, but the last bar always has one.
  expect(labels.length).toBeLessThan(60);
  expect(labels.at(-1)).toHaveTextContent("24 Dec, 14:00");
});

test("the map puts addresses at one place together", async () => {
  const [place, ...others] = groupByPlace(sources);
  expect(others).toEqual([]);
  expect(place).toMatchObject({ name: "Nairobi, Kenya", alerts: 6, demo: true });

  await open();
  const map = card("Where alerts come from");
  expect(map).toHaveTextContent("1 without a known location");
  await userEvent.hover(within(map).getByRole("img", { name: "Nairobi, Kenya: 6 alerts" }));
  expect(map.querySelector(".tooltip")).toHaveTextContent("198.51.100.20, 198.51.100.31");
});

test("techniques link to MITRE", async () => {
  await open();
  expect(screen.getByRole("link", { name: "T1110.001" })).toHaveAttribute(
    "href",
    "https://attack.mitre.org/techniques/T1110/001/",
  );
  expect(card("MITRE ATT&CK techniques")).toHaveTextContent("T9999"); // Has no name yet
});

test("choosing an address filters the alerts, choosing it again stops that", async () => {
  const requests = await open();
  const address = within(card("Top attacking IPs")).getByRole("button", { name: /198.51.100.20/ });
  await userEvent.click(address);
  expect(requests.at(-1)).toMatchObject({
    name: "GET /api/alerts",
    query: { ip: "198.51.100.20" },
  });
  await userEvent.click(address);
  expect(requests.at(-1).query.ip).toBeUndefined();
});

test("the period applies to the numbers and the list", async () => {
  const requests = await open();
  requests.length = 0;
  await userEvent.click(screen.getByRole("button", { name: "24 hours" }));
  expect(requests.map((request) => request.name).sort()).toEqual([
    "GET /api/alerts",
    "GET /api/stats",
  ]);
  const [first, second] = requests.map((request) => request.query.since);
  expect(first).toBe(second);
  expect(Date.now() - new Date(first)).toBeCloseTo(24 * 3600 * 1000, -4);

  await userEvent.click(screen.getByRole("button", { name: "All time" }));
  expect(requests.at(-1).query.since).toBeUndefined();
});

test("new data is loaded by itself", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const requests = await open();
  const before = requests.length;
  await act(() => vi.advanceTimersByTimeAsync(30_000));
  expect(requests.length).toBe(before + 2);
});

test("a failed update keeps the last numbers and says so", async () => {
  const answers = { ...everything };
  await open(answers);
  answers["GET /api/stats"] = 503;
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("may be out of date");
  expect(tile("Alerts")).toHaveTextContent("7");
});

test("an empty database is not an error", async () => {
  await open({
    ...everything,
    "GET /api/stats": emptyStats,
    "GET /api/alerts": { total: 0, items: [] },
  });
  expect(screen.getByText("No alerts in this period")).toBeVisible();
  expect(await screen.findByText("No alerts match")).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
});
