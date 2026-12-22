// Turns values from the API into text. Times are shown in the visitor's time zone.

export const LEVELS = ["low", "medium", "high", "critical"];
export const STATUSES = ["open", "investigating", "closed"];

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const number = new Intl.NumberFormat("en");
const dateTime = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const time = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const seconds = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });

export const formatNumber = (value) => number.format(value);
export const formatTime = (value) => dateTime.format(new Date(value));
export const capitalize = (word) => word.charAt(0).toUpperCase() + word.slice(1);
export const plural = (count, word) => `${formatNumber(count)} ${word}${count === 1 ? "" : "s"}`;

/** Labels for the timeline: only as detailed as the distance between the bars needs. */
export function timeLabels(starts) {
  const times = starts.map((start) => new Date(start));
  const step = times.length > 1 ? times[1] - times[0] : 0;
  const total = times.length > 1 ? times.at(-1) - times[0] : 0;
  return times.map((at) => {
    if (step >= DAY) return day.format(at);
    if (total && total < DAY) return (step < MINUTE ? seconds : time).format(at);
    return `${day.format(at)}, ${time.format(at)}`;
  });
}

/** "Nairobi, Kenya", or null when the place is unknown. */
export function placeName(source) {
  return [source.city, source.country ?? source.country_code].filter(Boolean).join(", ") || null;
}

/** The MITRE page of a technique, or null for text that is not a technique number. */
export function techniqueUrl(id) {
  if (!/^T\d{4}(\.\d{3})?$/.test(id)) return null;
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}
