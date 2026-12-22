import { formatNumber, placeName } from "./format.js";

const SHOWN = 8;

/** The addresses behind the most alerts. Choosing one filters the list of alerts. */
export default function TopSources({ sources, selected, onSelect }) {
  const top = sources.slice(0, SHOWN);
  const most = top[0]?.alerts ?? 1;

  return (
    <section className="card">
      <h2>Top attacking IPs</h2>
      <p className="quiet">By number of alerts. Choose one to see its alerts.</p>
      {top.length === 0 && <p className="empty">No addresses in this period</p>}
      <ol className="bars">
        {top.map((source) => (
          <li key={source.ip}>
            <button
              aria-pressed={source.ip === selected}
              onClick={() => onSelect(source.ip === selected ? "" : source.ip)}
            >
              <span className="name">{source.ip}</span>
              <span className="quiet">{about(source)}</span>
              <span className="bar">
                <i style={{ width: `${(source.alerts / most) * 100}%` }} />
              </span>
              <span className="count">{formatNumber(source.alerts)}</span>
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}

function about(source) {
  const facts = [placeName(source) ?? "Unknown place"];
  if (source.demo) facts.push("demo");
  if (source.abuse_score != null) facts.push(`abuse score ${source.abuse_score}%`);
  if (source.vt_malicious) facts.push(`${source.vt_malicious} vendors say malicious`);
  return facts.join(" · ");
}
