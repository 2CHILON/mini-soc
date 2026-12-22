import { useEffect, useState } from "react";

import { getAlerts } from "./api.js";
import { LEVELS, STATUSES, capitalize, formatNumber, formatTime } from "./format.js";
import { useLoad } from "./useLoad.js";

const PAGE = 20;

/** The list of alerts, newest first, with filters and pages. */
export default function Alerts({ since, round, ip, onIpChange, onOpen }) {
  const [level, setLevel] = useState("");
  const [status, setStatus] = useState("");
  const [offset, setOffset] = useState(0);

  // Other filters give another list, so start at its first page.
  useEffect(() => setOffset(0), [level, status, ip]);

  const { data, error, loading } = useLoad(
    (signal) => getAlerts({ since, level, status, ip, offset, limit: PAGE }, signal),
    [since, round, level, status, ip, offset],
  );

  return (
    <section className="card" aria-busy={loading}>
      <h2>Alerts</h2>
      <div className="filters">
        <Choice name="Level" value={level} options={LEVELS} onChange={setLevel} />
        <Choice name="Status" value={status} options={STATUSES} onChange={setStatus} />
        {ip && (
          <button onClick={() => onIpChange("")} aria-label={`Stop filtering on ${ip}`}>
            {ip} ✕
          </button>
        )}
      </div>
      {error && <p role="alert">{error.message}</p>}
      {data?.items.length === 0 && <p className="empty">No alerts match</p>}
      {data?.items.length > 0 && (
        <>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Level</th>
                  <th>Alert</th>
                  <th>From</th>
                  <th>On</th>
                  <th>Events</th>
                  <th>Last seen</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <Level level={alert.level} />
                    </td>
                    <td>
                      <button className="link" onClick={() => onOpen(alert.id)}>
                        {alert.title}
                      </button>
                    </td>
                    <td>{shorten(alert.src_ip)}</td>
                    <td>{shorten(alert.host)}</td>
                    <td>{formatNumber(alert.event_count)}</td>
                    <td>{formatTime(alert.last_seen)}</td>
                    <td>{capitalize(alert.status)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pages offset={offset} total={data.total} onChange={setOffset} />
        </>
      )}
    </section>
  );
}

export function Level({ level }) {
  return (
    <span className="level">
      <i className={`swatch ${level}`} />
      {capitalize(level)}
    </span>
  );
}

function Choice({ name, value, options, onChange }) {
  return (
    <label>
      {name}
      <select value={value} onChange={(event) => onChange(event.target.value)}>
        <option value="">All</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {capitalize(option)}
          </option>
        ))}
      </select>
    </label>
  );
}

function Pages({ offset, total, onChange }) {
  const last = Math.min(offset + PAGE, total);
  return (
    <div className="filters">
      <button disabled={offset === 0} onClick={() => onChange(offset - PAGE)}>
        Newer
      </button>
      <button disabled={last >= total} onClick={() => onChange(offset + PAGE)}>
        Older
      </button>
      <span className="quiet">
        {formatNumber(offset + 1)} to {formatNumber(last)} of {formatNumber(total)}
      </span>
    </div>
  );
}

function shorten(values) {
  if (values.length === 0) return "–";
  return values.length === 1 ? values[0] : `${values[0]} +${values.length - 1}`;
}
