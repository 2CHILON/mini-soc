import { formatNumber, techniqueUrl } from "./format.js";

// Names from https://attack.mitre.org for the techniques in our rules.
// A new rule works without a name here. It then shows only its number.
const NAMES = {
  "T1078": "Valid Accounts",
  "T1098.007": "Additional Local or Domain Groups",
  "T1110.001": "Password Guessing",
  "T1136": "Create Account",
  "T1190": "Exploit Public-Facing Application",
  "T1595.002": "Vulnerability Scanning",
};

/** The attack methods that were seen, in the terms of MITRE ATT&CK. */
export default function Techniques({ counts }) {
  const rows = Object.entries(counts).sort(([, a], [, b]) => b - a);
  const most = rows[0]?.[1] ?? 1;

  return (
    <section className="card">
      <h2>MITRE ATT&amp;CK techniques</h2>
      <p className="quiet">Attack methods behind the alerts</p>
      {rows.length === 0 && <p className="empty">No techniques in this period</p>}
      <ol className="bars">
        {rows.map(([id, count]) => (
          <li key={id}>
            <div>
              <span className="name">
                <Technique id={id} />
              </span>
              <span className="quiet">{NAMES[id]}</span>
              <span className="bar">
                <i style={{ width: `${(count / most) * 100}%` }} />
              </span>
              <span className="count">{formatNumber(count)}</span>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

/** A technique number that links to its page at MITRE. */
export function Technique({ id }) {
  const url = techniqueUrl(id);
  if (!url) return id;
  return (
    <a href={url} target="_blank" rel="noreferrer">
      {id}
    </a>
  );
}
