import {
  Bar,
  BarChart,
  BarStack,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { LEVELS, capitalize, formatTime, plural, timeLabels } from "./format.js";

/** New alerts over time, stacked by level. */
export default function Timeline({ bars }) {
  const labels = timeLabels(bars.map((bar) => bar.start));
  const labelOf = new Map(bars.map((bar, index) => [bar.start, labels[index]]));

  return (
    <section className="card wide">
      <h2>Alert timeline</h2>
      <p className="quiet">New alerts by level, at the time of their first event</p>
      {bars.length === 0 ? (
        <p className="empty">No alerts in this period</p>
      ) : (
        <>
          <ul className="legend">
            {LEVELS.map((level) => (
              <li key={level}>
                <i className={`swatch ${level}`} />
                {capitalize(level)}
              </li>
            ))}
          </ul>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={bars} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid vertical={false} stroke="var(--grid)" />
              {/* The start is unique. Two days can have the same label, such as 10:00. */}
              <XAxis
                dataKey="start"
                tickFormatter={(start) => labelOf.get(start)}
                interval="preserveStartEnd"
                minTickGap={24}
                stroke="var(--axis)"
                tickLine={false}
                tick={{ fill: "var(--quiet)", fontSize: 12 }}
              />
              <YAxis
                allowDecimals={false}
                width={36}
                axisLine={false}
                tickLine={false}
                tick={{ fill: "var(--quiet)", fontSize: 12 }}
              />
              <Tooltip content={<BarTooltip />} cursor={{ fill: "var(--hover)" }} />
              <BarStack radius={[4, 4, 0, 0]}>
                {LEVELS.map((level) => (
                  <Bar
                    key={level}
                    dataKey={(bar) => bar.levels[level] ?? 0}
                    name={level}
                    fill={`var(--${level})`}
                    stroke="var(--card)"
                    maxBarSize={24}
                    isAnimationActive={false}
                  />
                ))}
              </BarStack>
            </BarChart>
          </ResponsiveContainer>
          <TimelineTable bars={bars} />
        </>
      )}
    </section>
  );
}

function BarTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const { start, levels } = payload[0].payload;
  const total = Object.values(levels).reduce((sum, count) => sum + count, 0);
  return (
    <div className="tooltip">
      <div className="quiet">From {formatTime(start)}</div>
      <strong>{plural(total, "alert")}</strong>
      {LEVELS.filter((level) => levels[level])
        .reverse()
        .map((level) => (
          <div key={level}>
            <i className={`swatch ${level}`} />
            <strong>{levels[level]}</strong> {level}
          </div>
        ))}
    </div>
  );
}

/** The same numbers for screen readers, and for anyone who prefers a table. */
function TimelineTable({ bars }) {
  return (
    <details>
      <summary>Show as table</summary>
      <table>
        <thead>
          <tr>
            <th>From</th>
            {LEVELS.map((level) => (
              <th key={level}>{capitalize(level)}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {bars
            .filter((bar) => Object.keys(bar.levels).length > 0)
            .map((bar) => (
              <tr key={bar.start}>
                <td>{formatTime(bar.start)}</td>
                {LEVELS.map((level) => (
                  <td key={level}>{bar.levels[level] ?? 0}</td>
                ))}
              </tr>
            ))}
        </tbody>
      </table>
    </details>
  );
}
