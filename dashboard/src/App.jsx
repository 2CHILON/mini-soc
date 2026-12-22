import { useEffect, useState } from "react";

import { LOGGED_OUT, getUser, logOut } from "./api.js";
import Dashboard from "./Dashboard.jsx";
import Login from "./Login.jsx";

/** Shows the login page or the dashboard. */
export default function App() {
  const [user, setUser] = useState(null);
  const [checking, setChecking] = useState(true);
  const [problem, setProblem] = useState(null);

  useEffect(() => {
    const forget = () => setUser(null);
    window.addEventListener(LOGGED_OUT, forget);
    // The cookie is hidden from scripts, so only the API knows if it still works.
    getUser()
      .then(setUser, (error) => error.status !== 401 && setProblem(error.message))
      .finally(() => setChecking(false));
    return () => window.removeEventListener(LOGGED_OUT, forget);
  }, []);

  async function leave() {
    try {
      await logOut();
      setUser(null);
    } catch (error) {
      // Still logged in, so do not pretend otherwise.
      if (error.status !== 401) window.alert(`Could not log out: ${error.message}`);
    }
  }

  if (checking) return null;
  if (!user) return <Login onLogin={setUser} problem={problem} />;
  return <Dashboard user={user} onLogOut={leave} />;
}
