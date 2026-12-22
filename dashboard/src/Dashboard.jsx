import { useEffect, useMemo, useState } from "react";

import AlertDetails from "./AlertDetails.jsx";
import Alerts from "./Alerts.jsx";
import { getStats } from "./api.js";
import { formatNumber } from "./format.js";
import SourceMap from "./SourceMap.jsx";
import Techniques from "./Techniques.jsx";
import Timeline from "./Timeline.jsx";
import TopSources from "./TopSources.jsx";
import { useLoad } from "./useLoad.js";

const PERIODS = [
  { name: "24 hours", hours: 24 },
  { name: "7 days", hours: 7 * 24 },
  { name: "30 days", hours: 30 * 24 },
  { name: "All time", hours: null },
];
const REFRESH_SECONDS = 30;

export default function Dashboard({ user, onLogOut }) {
  const [period, setPeriod] = useState(PERIODS[1]);
  const [ip, setIp] = useState("");
  const [openAlert, setOpenAlert] = useState(null);
  const [round, setRound] = useState(0);
  const refresh = () => setRound((last) => last + 1);

  useEffect(() => {
    // A hidden tab does not need new data.
    const timer = setInterval(() => !document.hidden && refresh(), REFRESH_SECONDS * 1000);
    return () => clearInterval(timer);
  }, []);

  // One start time for all parts of the page, so their numbers agree.
  const since = useMemo(
    () =>
      period.hours
        ? new Date(Date.now() - period.hours * 3600 * 1000).toISOString()
        : undefined,
    [period, round],
  );
  const { data: stats, error, loading } = useLoad(
    (signal) => getStats({ since }, signal),
    [since, round],
  );

  return (
    <>
      <header>
        <h1>MiniSOC</h1>
        <span className="user">Logged in as {user.username}</span>
        <button onClick={onLogOut}>Log out</button>
      </header>
      <main>
        <div className="filters">
          <div className="choices" role="group" aria-label="Period">
            {PERIODS.map((choice) => (
              <button
                key={choice.name}
                aria-pressed={choice === period}
                onClick={() => setPeriod(choice)}
              >
                {choice.name}
              </button>
            ))}
          </div>
          <button onClick={refresh}>Refresh</button>
          <span className="quiet">Updates every {REFRESH_SECONDS} seconds</span>
        </div>

        {error && (
          <p role="alert">
            {error.message}. {stats && "These numbers may be out of date."}
          </p>
        )}
        {!stats && loading && <p className="quiet">Loading…</p>}
        {stats && (
          <div className="grid" aria-busy={loading}>
            <Tiles stats={stats} />
            <Timeline bars={stats.timeline} />
            <SourceMap sources={stats.sources} />
            <TopSources sources={stats.sources} selected={ip} onSelect={setIp} />
            <Techniques counts={stats.techniques} />
          </div>
        )}
        <Alerts since={since} round={round} ip={ip} onIpChange={setIp} onOpen={setOpenAlert} />
      </main>
      {openAlert && (
        <AlertDetails
          key={openAlert}
          id={openAlert}
          canEdit={user.can_edit}
          onChange={refresh}
          onClose={() => setOpenAlert(null)}
        />
      )}
    </>
  );
}

function Tiles({ stats }) {
  const { levels, statuses } = stats;
  const tiles = {
    Alerts: stats.alerts,
    "Open alerts": statuses.open ?? 0,
    "High or critical": (levels.high ?? 0) + (levels.critical ?? 0),
    "Events checked": stats.events,
  };
  return (
    <dl className="tiles">
      {Object.entries(tiles).map(([name, value]) => (
        <div className="card" key={name}>
          <dt>{name}</dt>
          <dd>{formatNumber(value)}</dd>
        </div>
      ))}
    </dl>
  );
}
