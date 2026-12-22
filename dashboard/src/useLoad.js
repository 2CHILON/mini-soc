import { useEffect, useState } from "react";

/**
 * Load something from the API, and again whenever `keys` change.
 * The last answer stays until the next one arrives, so the page does not flicker.
 */
export function useLoad(load, keys) {
  const [state, setState] = useState({ data: null, error: null, loading: true });

  useEffect(() => {
    // Cancels an older request, so a slow answer cannot replace a newer one.
    const request = new AbortController();
    setState((last) => ({ ...last, loading: true }));
    load(request.signal).then(
      (data) => !request.signal.aborted && setState({ data, error: null, loading: false }),
      (error) =>
        !request.signal.aborted && setState((last) => ({ ...last, error, loading: false })),
    );
    return () => request.abort();
  }, keys);

  return state;
}
