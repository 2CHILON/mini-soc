// Every request to the API goes through this file.

export const LOGGED_OUT = "minisoc-logged-out";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function send(method, path, { query = {}, body, signal } = {}) {
  const filled = Object.entries(query).filter(([, value]) => value !== undefined && value !== "");
  const search = filled.length ? `?${new URLSearchParams(filled)}` : "";
  let response;
  try {
    response = await fetch(`/api${path}${search}`, {
      method,
      signal,
      headers: body && { "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
    });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new ApiError(0, "The server cannot be reached");
  }
  if (response.status === 204) return null;

  // nginx answers with a web page instead of JSON when the API is down.
  const answer = await response.json().catch(() => ({}));
  if (response.ok) return answer;
  if (response.status === 401 && path !== "/login") {
    // The session has ended. App.jsx listens for this and shows the login page.
    window.dispatchEvent(new Event(LOGGED_OUT));
  }
  const reason = typeof answer.detail === "string" ? answer.detail : "The API is not available";
  throw new ApiError(response.status, reason);
}

export const logIn = (username, password) =>
  send("POST", "/login", { body: { username, password } });
export const logOut = () => send("POST", "/logout");
export const getUser = () => send("GET", "/me");
export const getStats = (query, signal) => send("GET", "/stats", { query, signal });
export const getAlerts = (query, signal) => send("GET", "/alerts", { query, signal });
export const getAlert = (id, signal) => send("GET", `/alerts/${id}`, { signal });
export const setStatus = (id, status) => send("PATCH", `/alerts/${id}`, { body: { status } });
