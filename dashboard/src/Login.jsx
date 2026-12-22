import { useState } from "react";

import { logIn } from "./api.js";

export default function Login({ onLogin, problem }) {
  const [error, setError] = useState(problem);
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    try {
      onLogin(await logIn(form.get("username"), form.get("password")));
    } catch (failure) {
      setError(failure.message);
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <form className="card" onSubmit={submit}>
        <h1>MiniSOC</h1>
        <label>
          Username
          <input name="username" autoComplete="username" required autoFocus />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        {error && <p role="alert">{error}</p>}
        <button className="primary" disabled={busy}>
          Log in
        </button>
      </form>
    </main>
  );
}
