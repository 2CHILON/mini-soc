import { expect, test } from "vitest";

import { formatTime, placeName, techniqueUrl, timeLabels } from "../src/format.js";

test("times are shown in the time zone of the visitor", () => {
  expect(formatTime("2026-12-22T10:02:05Z")).toContain("13:02:05");
});

test.each([
  ["hours of one day", ["2026-12-22T07:00:00Z", "2026-12-22T08:00:00Z"], ["10:00", "11:00"]],
  [
    "seconds of one minute",
    ["2026-12-22T07:00:05Z", "2026-12-22T07:00:10Z"],
    ["10:00:05", "10:00:10"],
  ],
  ["days", ["2026-12-20T21:00:00Z", "2026-12-21T21:00:00Z"], ["21 Dec", "22 Dec"]],
  ["one bar", ["2026-12-22T07:00:00Z"], ["22 Dec, 10:00"]],
  [
    "hours of several days",
    ["2026-12-21T07:00:00Z", "2026-12-21T19:00:00Z", "2026-12-22T07:00:00Z"],
    ["21 Dec, 10:00", "21 Dec, 22:00", "22 Dec, 10:00"],
  ],
])("timeline labels for %s", (_, starts, labels) => {
  expect(timeLabels(starts)).toEqual(labels);
});

test("a place uses what is known", () => {
  expect(placeName({ city: "Nairobi", country: "Kenya" })).toBe("Nairobi, Kenya");
  expect(placeName({ city: null, country: null, country_code: "KE" })).toBe("KE");
  expect(placeName({ city: null, country: null })).toBeNull();
});

test("only real technique numbers become links", () => {
  expect(techniqueUrl("T1110.001")).toBe("https://attack.mitre.org/techniques/T1110/001/");
  expect(techniqueUrl("T1190")).toBe("https://attack.mitre.org/techniques/T1190/");
  expect(techniqueUrl("T1190/../../evil")).toBeNull();
});
