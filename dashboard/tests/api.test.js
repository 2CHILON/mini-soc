import { expect, test, vi } from "vitest";

import { LOGGED_OUT, getAlerts, getStats, logIn } from "../src/api.js";
import { fakeApi } from "./fakeApi.js";

test("empty filters are left out, because the API refuses them", async () => {
  const requests = fakeApi({ "GET /api/alerts": { total: 0, items: [] } });
  await getAlerts({ level: "", since: undefined, ip: "10.0.0.0/8", offset: 0 });
  expect(requests[0].query).toEqual({ ip: "10.0.0.0/8", offset: "0" });
});

test("an ended session is announced, but a wrong password is not", async () => {
  const listener = vi.fn();
  window.addEventListener(LOGGED_OUT, listener);
  fakeApi({ "POST /api/login": 401, "GET /api/stats": 401 });

  await expect(logIn("admin", "wrong")).rejects.toMatchObject({ status: 401 });
  expect(listener).not.toHaveBeenCalled();
  await expect(getStats({})).rejects.toMatchObject({ status: 401 });
  expect(listener).toHaveBeenCalledOnce();
  window.removeEventListener(LOGGED_OUT, listener);
});

test("an error page from nginx gives a readable message", async () => {
  vi.stubGlobal("fetch", async () => new Response("<html>502</html>", { status: 502 }));
  await expect(getStats({})).rejects.toThrow("The API is not available");
});

test("no connection gives a readable message", async () => {
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("Failed to fetch");
  });
  await expect(getStats({})).rejects.toThrow("The server cannot be reached");
});
