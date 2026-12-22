import { useEffect, useRef, useState } from "react";

import { Level } from "./Alerts.jsx";
import { getAlert, setStatus } from "./api.js";
import { STATUSES, capitalize, formatNumber, formatTime, placeName } from "./format.js";
import { Technique } from "./Techniques.jsx";
import { useLoad } from "./useLoad.js";

/** Everything about one alert, in a window above the page. */
export default function AlertDetails({ id, canEdit, onChange, onClose }) {
  const dialog = useRef(null);
  const [changed, setChanged] = useState(null);
  const [problem, setProblem] = useState(null);
  const { data, error } = useLoad((signal) => getAlert(id, signal), [id]);
  const alert = changed ?? data;

  useEffect(() => dialog.current.showModal(), []);

  async function change(status) {
    try {
      setChanged(await setStatus(id, status));
      setProblem(null);
      onChange();
    } catch (failure) {
      setProblem(`The status was not changed: ${failure.message}`);
    }
  }

  return (
    <dialog ref={dialog} onClose={onClose} aria-label="Alert details">
      <button className="close" onClick={() => dialog.current.close()}>
        Close
      </button>
      {error && <p role="alert">{error.message}</p>}
      {alert && (
        <>
          <h2>{alert.title}</h2>
          <p>{alert.description}</p>
          <div className="filters">
            <Level level={alert.level} />
            <div className="choices" role="group" aria-label="Status">
              {STATUSES.map((status) => (
                <button
                  key={status}
                  aria-pressed={status === alert.status}
                  disabled={!canEdit}
                  onClick={() => status !== alert.status && change(status)}
                >
                  {capitalize(status)}
                </button>
              ))}
            </div>
            {!canEdit && <span className="quiet">Only admin can change the status</span>}
          </div>
          {problem && <p role="alert">{problem}</p>}
          <Facts alert={alert} />
          <h3>Original logs</h3>
          <p className="quiet">
            {alert.events.length} of {formatNumber(alert.event_count)}
          </p>
          {/* React shows this as text. HTML inside a log is never run. */}
          {alert.events.map((event) => (
            <pre key={event.id}>{event.raw}</pre>
          ))}
        </>
      )}
    </dialog>
  );
}

function Facts({ alert }) {
  const facts = {
    "First seen": formatTime(alert.first_seen),
    "Last seen": formatTime(alert.last_seen),
    Host: alert.host.join(", "),
    User: alert.user.join(", "),
    "Changed account": alert.target_user.join(", "),
    Address: alert.src_ip.map((ip) => (
      <div key={ip}>
        {ip} <Known source={alert.sources.find((source) => source.ip === ip)} />
      </div>
    )),
    "MITRE ATT&CK": (
      <>
        {alert.mitre_tactics.join(", ")}:{" "}
        {alert.mitre_techniques.map((technique) => (
          <span key={technique}>
            <Technique id={technique} />{" "}
          </span>
        ))}
      </>
    ),
  };
  return (
    <dl className="facts">
      {Object.entries(facts)
        .filter(([, value]) => value.length !== 0)
        .map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
    </dl>
  );
}

function Known({ source }) {
  if (!source) return null;
  const facts = [];
  if (placeName(source)) facts.push(`${placeName(source)}${source.demo ? " (demo place)" : ""}`);
  if (source.abuse_score != null) {
    facts.push(`AbuseIPDB ${source.abuse_score}%, ${formatNumber(source.abuse_reports ?? 0)} reports`);
  }
  if (source.vt_malicious != null) {
    facts.push(`VirusTotal ${source.vt_malicious} of ${source.vt_engines ?? "?"}`);
  }
  return <span className="quiet">{facts.join(" · ")}</span>;
}
