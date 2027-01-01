import { useEffect, useState } from 'react';
import { locale, t } from './i18n';
import type { ScheduleRange } from './types';

// A Schedule's weekdays, 1 for Monday to 7 for Sunday, as the engine numbers them.
export const weekdays = [1, 2, 3, 4, 5, 6, 7];

const dayFormats = { short: new Intl.DateTimeFormat(locale, { weekday: 'short', timeZone: 'UTC' }), long: new Intl.DateTimeFormat(locale, { weekday: 'long', timeZone: 'UTC' }) };

// weekdayName is a weekday's name in the page's language: 1 January 2024 was a Monday.
export const weekdayName = (day: number, length: 'short' | 'long' = 'short') => dayFormats[length].format(Date.UTC(2024, 0, day));

const nextDay = (range: ScheduleRange) => range.end <= range.start;
export const allDay = (range: ScheduleRange) => range.start === '00:00' && range.end === '00:00';

// daysText names weekdays, three or more in a row by the first and the last. Monday follows Sunday: Sun–Thu.
function daysText(days: number[]) {
  if (days.length === weekdays.length) return t('schedules.everyDay');
  const runs: number[][] = [];
  for (const day of days.toSorted((a, b) => a - b)) {
    const run = runs.at(-1);
    if (run && run.at(-1) === day - 1) run.push(day);
    else runs.push([day]);
  }
  if (runs.length > 1 && runs[0][0] === 1 && runs.at(-1)!.at(-1) === 7) runs.unshift([...runs.pop()!, ...runs.shift()!]);
  return runs.map((run) => (run.length > 2 ? `${weekdayName(run[0])}–${weekdayName(run.at(-1)!)}` : run.map((day) => weekdayName(day)).join(', '))).join(', ');
}

// rangeText is a range as a person says it: Mon–Thu 21:00–07:00 the next day.
export function rangeText(range: ScheduleRange) {
  const days = daysText(range.weekdays);
  if (allDay(range)) return t('schedules.range.allDay', { days });
  const times = { days, start: range.start, end: range.end === '00:00' ? '24:00' : range.end };
  return t(nextDay(range) && range.end !== '00:00' ? 'schedules.range.nextDay' : 'schedules.range', times);
}

// wallClock is the weekday and the time of day in a time zone: undefined when the browser does not know the zone, as an
// older browser may not know one that the engine does.
export function wallClock(zone: string, now: Date) {
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat('en-GB', { timeZone: zone, weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  } catch {
    return undefined;
  }
  const parts = format.formatToParts(now);
  const part = (type: string) => parts.find((p) => p.type === type)?.value ?? '';
  return { weekday: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].indexOf(part('weekday')) + 1, time: `${part('hour')}:${part('minute')}` };
}

// scheduleActive tells whether a Schedule is active at now: undefined when the browser does not know the zone. An end
// that is not after the start is on the next day.
// shortcut: it compares times of day. The packet filter takes one instant for a start or an end that a clock change skips
// or repeats, so the two can differ for up to that hour, twice a year. Port clientpolicy's instant when that matters.
export function scheduleActive(ranges: ScheduleRange[], zone: string, now: Date) {
  const here = wallClock(zone, now);
  if (!here) return undefined;
  const { weekday, time } = here;
  const before = weekday === 1 ? 7 : weekday - 1;
  return ranges.some((range) => (nextDay(range)
    ? (range.weekdays.includes(weekday) && time >= range.start) || (range.weekdays.includes(before) && time < range.end)
    : range.weekdays.includes(weekday) && time >= range.start && time < range.end));
}

// useMinute is the time, anew at each full minute, when a Schedule can start or end.
export function useMinute() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = setTimeout(() => setNow(new Date()), 60_000 - (Date.now() % 60_000));
    return () => clearTimeout(timer);
  }, [now]);
  return now;
}
