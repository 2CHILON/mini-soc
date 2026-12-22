import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";

import App from "../src/App.jsx";
import { admin, everything, fakeApi } from "./fakeApi.js";

async function logInWith(password) {
  await userEvent.type(await screen.findByLabelText("Username"), "admin");
  await userEvent.type(screen.getByLabelText("Password"), password);
  await userEvent.click(screen.getByRole("button", { name: "Log in" }));
}

test("nothing is requested before the login", async () => {
  const requests = fakeApi({ "GET /api/me": 401 });
  render(<App />);
  await screen.findByRole("button", { name: "Log in" });
  expect(requests.map((request) => request.name)).toEqual(["GET /api/me"]);
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a wrong password shows why, the right one opens the dashboard", async () => {
  fakeApi({
    ...everything,
    "GET /api/me": 401,
    "POST /api/login": ({ body }) => (body.password === "right" ? admin : 401),
  });
  render(<App />);
  await logInWith("wrong");
  expect(await screen.findByRole("alert")).toHaveTextContent("Error 401");

  await userEvent.clear(screen.getByLabelText("Username"));
  await userEvent.clear(screen.getByLabelText("Password"));
  await logInWith("right");
  expect(await screen.findByText("Logged in as admin")).toBeVisible();
});

test("logging out goes back to the login page", async () => {
  const requests = fakeApi(everything);
  render(<App />);
  await userEvent.click(await screen.findByRole("button", { name: "Log out" }));
  expect(await screen.findByRole("button", { name: "Log in" })).toBeVisible();
  expect(requests.at(-1).name).toBe("POST /api/logout");
});

test("an ended session goes back to the login page", async () => {
  fakeApi({ ...everything, "GET /api/stats": 401, "GET /api/alerts": 401 });
  render(<App />);
  expect(await screen.findByRole("button", { name: "Log in" })).toBeVisible();
});
