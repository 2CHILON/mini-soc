import { vi } from "vitest";

// Answers in the same form as api/models.py.

export const ALERT_ID = "a".repeat(64);

const kenya = {
  ip: "198.51.100.20",
  city: "Nairobi",
  country: "Kenya",
  country_code: "KE",
  location: { lat: -1.29, lon: 36.82 },
  demo: true,
};
const unknown = { ip: "10.0.0.5", city: null, country: null, location: null, demo: false };

export const sources = [
  { ...kenya, alerts: 4, abuse_score: 90 },
  { ...kenya, ip: "198.51.100.31", alerts: 2 },
  { ...unknown, alerts: 1 },
];

export const stats = {
  events: 1234,
  alerts: 7,
  event_types: { login_failed: 1234 },
  levels: { high: 4, medium: 2, critical: 1 },
  statuses: { open: 6, closed: 1 },
  rules: { "SSH brute force": 7 },
  techniques: { "T1110.001": 5, T9999: 2 },
  timeline: [
    { start: "2026-12-22T07:00:00Z", levels: { high: 4, medium: 2 } },
    { start: "2026-12-22T08:00:00Z", levels: {} },
    { start: "2026-12-22T09:00:00Z", levels: { critical: 1 } },
  ],
  sources,
};

export const emptyStats = {
  events: 0,
  alerts: 0,
  event_types: {},
  levels: {},
  statuses: {},
  rules: {},
  techniques: {},
  timeline: [],
  sources: [],
};

export const alert = {
  id: ALERT_ID,
  rule_id: "rule-1",
  title: "SSH brute force",
  description: "Many failed logins from one address",
  level: "high",
  status: "open",
  mitre_tactics: ["Credential Access"],
  mitre_techniques: ["T1110.001"],
  first_seen: "2026-12-22T07:00:00Z",
  last_seen: "2026-12-22T07:05:00Z",
  created_at: "2026-12-22T07:05:10Z",
  event_count: 12,
  host: ["web-1", "web-2"],
  src_ip: ["198.51.100.20"],
  user: ["root"],
  target_user: [],
  sources: [{ ...kenya, abuse_score: 90, abuse_reports: 1500 }],
};

export const details = {
  ...alert,
  events: [{ id: "e1", raw: "Failed password for <img src=x onerror=alert(1)>" }],
};

export const admin = { username: "admin", can_edit: true };
export const viewer = { username: "viewer", can_edit: false };

/**
 * Replace the network with fixed answers, such as {"GET /api/me": admin}.
 * A number is an error with that status. A function gets the request.
 * Returns the list of requests that were made.
 */
export function fakeApi(answers) {
  const requests = [];
  vi.stubGlobal("fetch", async (address, { method, body }) => {
    const url = new URL(address, "http://localhost");
    const request = {
      name: `${method} ${url.pathname}`,
      query: Object.fromEntries(url.searchParams),
      body: body && JSON.parse(body),
    };
    requests.push(request);
    let answer = answers[request.name];
    if (answer === undefined) throw new Error(`Unexpected request: ${request.name}`);
    if (typeof answer === "function") answer = answer(request);
    if (typeof answer === "number") return Response.json({ detail: `Error ${answer}` }, { status: answer });
    return answer === null ? new Response(null, { status: 204 }) : Response.json(answer);
  });
  return requests;
}

export const everything = {
  "GET /api/me": admin,
  "GET /api/stats": stats,
  "GET /api/alerts": { total: 45, items: [alert] },
  [`GET /api/alerts/${ALERT_ID}`]: details,
  [`PATCH /api/alerts/${ALERT_ID}`]: ({ body }) => ({ ...details, status: body.status }),
  "POST /api/logout": null,
};
