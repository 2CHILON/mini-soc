import { geoEqualEarth, geoPath } from "d3-geo";
import { useState } from "react";
import { feature } from "topojson-client";
import world from "world-atlas/countries-110m.json";

import { formatNumber, placeName, plural } from "./format.js";

const WIDTH = 800;
const HEIGHT = 370;
const MIN_RADIUS = 5;
const MAX_RADIUS = 22;
const ANTARCTICA = "010";

// The map is part of the dashboard. Loading one from a map service would tell
// that service who is watching which places.
const land = feature(world, world.objects.countries);
land.features = land.features.filter((country) => country.id !== ANTARCTICA);
const projection = geoEqualEarth().fitSize([WIDTH, HEIGHT], land);
const toPath = geoPath(projection);
const countries = land.features.map((country, index) => ({ key: index, path: toPath(country) }));

/** Put addresses at the same place together, with the most alerts first. */
export function groupByPlace(sources) {
  const places = new Map();
  for (const source of sources) {
    if (!source.location) continue;
    const { lat, lon } = source.location;
    const key = `${lat},${lon}`;
    const place = places.get(key) ?? {
      key,
      name: placeName(source) ?? "Unnamed place",
      point: projection([lon, lat]),
      demo: source.demo,
      ips: [],
      alerts: 0,
    };
    place.ips.push(source.ip);
    place.alerts += source.alerts;
    places.set(key, place);
  }
  return [...places.values()].sort((a, b) => b.alerts - a.alerts);
}

export default function SourceMap({ sources }) {
  const [active, setActive] = useState(null);
  const places = groupByPlace(sources);
  const unknown = sources.filter((source) => !source.location).length;
  const most = places[0]?.alerts ?? 1;
  const shown = places.find((place) => place.key === active);

  return (
    <section className="card wide">
      <h2>Where alerts come from</h2>
      <p className="quiet">
        Larger circles mean more alerts. Locations are estimates.
        {unknown > 0 && ` ${formatNumber(unknown)} without a known location.`}
      </p>
      <div className="map">
        <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="group" aria-label="World map of alert sources">
          {countries.map((country) => (
            <path key={country.key} className="country" d={country.path} />
          ))}
          {/* The largest are drawn first, so they never hide a smaller one. */}
          {places.map((place) => {
            const radius = Math.max(MIN_RADIUS, MAX_RADIUS * Math.sqrt(place.alerts / most));
            const [x, y] = place.point;
            return (
              <g
                key={place.key}
                className="place"
                tabIndex={0}
                role="img"
                aria-label={`${place.name}: ${plural(place.alerts, "alert")}`}
                onPointerEnter={() => setActive(place.key)}
                onPointerLeave={() => setActive(null)}
                onFocus={() => setActive(place.key)}
                onBlur={() => setActive(null)}
              >
                <circle cx={x} cy={y} r={radius} />
                {/* Invisible, so that small circles are easy to point at. */}
                <circle className="target" cx={x} cy={y} r={Math.max(radius, 14)} />
              </g>
            );
          })}
        </svg>
        {shown && <PlaceTooltip place={shown} />}
      </div>
      {places.length > 0 && <PlaceTable places={places} />}
    </section>
  );
}

function PlaceTooltip({ place }) {
  const [x, y] = place.point;
  const side = x > WIDTH / 2 ? "left" : "right";
  return (
    <div
      className={`tooltip ${side}`}
      style={{ left: `${(x / WIDTH) * 100}%`, top: `${(y / HEIGHT) * 100}%` }}
    >
      <strong>{plural(place.alerts, "alert")}</strong>
      <div>
        {place.name}
        {place.demo && " (demo place)"}
      </div>
      <div className="quiet">
        {place.ips.slice(0, 5).join(", ")}
        {place.ips.length > 5 && ` and ${place.ips.length - 5} more`}
      </div>
    </div>
  );
}

function PlaceTable({ places }) {
  return (
    <details>
      <summary>Show as table</summary>
      <table>
        <thead>
          <tr>
            <th>Place</th>
            <th>Addresses</th>
            <th>Alerts</th>
          </tr>
        </thead>
        <tbody>
          {places.map((place) => (
            <tr key={place.key}>
              <td>
                {place.name}
                {place.demo && " (demo)"}
              </td>
              <td>{place.ips.join(", ")}</td>
              <td>{place.alerts}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
