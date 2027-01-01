import { expect, it } from 'vitest';
import { rangeText, scheduleActive, wallClock } from './schedules';

const night = { weekdays: [5, 7], start: '22:00', end: '06:00' };
const sunday = { weekdays: [7], start: '00:00', end: '00:00' };
const morning = { weekdays: [1], start: '09:00', end: '17:00' };

// Instants like those of internal/generation's TestScheduleStates, which the packet filter follows.
it.each([
  ['2026-12-18T20:59:59Z', [night, morning], false], // Friday 21:59:59 in Amsterdam
  ['2026-12-18T21:00:00Z', [night, morning], true], // Friday 22:00
  ['2026-12-19T04:59:59Z', [night, morning], true], // Saturday 05:59:59, the night that began on Friday
  ['2026-12-19T05:00:00Z', [night, morning], false],
  ['2026-12-19T22:30:00Z', [sunday], false], // Saturday 23:30
  ['2026-12-19T23:00:00Z', [sunday], true], // Sunday 00:00
  ['2026-12-20T22:59:59Z', [sunday], true], // Sunday 23:59:59
  ['2026-12-20T23:00:00Z', [sunday], false],
  ['2026-12-20T23:30:00Z', [night], true], // Monday 00:30, the night that began on Sunday
  ['2026-12-21T08:00:00Z', [morning], true], // Monday 09:00
  ['2026-12-21T16:00:00Z', [morning], false], // Monday 17:00
  ['2026-07-03T20:00:00Z', [night], true], // Friday 22:00 in summer
])('at %s', (at, ranges, active) => {
  expect(scheduleActive(ranges, 'Europe/Amsterdam', new Date(at))).toBe(active);
});

it('cannot tell in a zone that the browser does not know', () => {
  expect(wallClock('Europe/Nowhere', new Date('2026-12-19T23:05:00Z'))).toBeUndefined();
  expect(scheduleActive([sunday], 'Europe/Nowhere', new Date('2026-12-19T23:05:00Z'))).toBeUndefined();
});

it('says the time in a zone', () => {
  expect(wallClock('Europe/Amsterdam', new Date('2026-12-19T23:05:00Z'))).toEqual({ weekday: 7, time: '00:05' });
});

it.each([
  [{ weekdays: [1, 2, 3, 4, 7], start: '21:00', end: '07:00' }, 'Sun–Thu 21:00–07:00 the next day'],
  [{ weekdays: [1, 7], start: '08:00', end: '09:00' }, 'Sun, Mon 08:00–09:00'],
  [{ weekdays: [1, 3, 5, 6, 7], start: '08:00', end: '09:00' }, 'Fri–Mon, Wed 08:00–09:00'],
  [{ weekdays: [6, 7], start: '09:30', end: '12:00' }, 'Sat, Sun 09:30–12:00'],
  [{ weekdays: [1, 2, 3, 4, 5, 6, 7], start: '00:00', end: '00:00' }, 'Every day, all day'],
  [{ weekdays: [3], start: '00:00', end: '00:00' }, 'Wed, all day'],
  [{ weekdays: [5], start: '20:00', end: '00:00' }, 'Fri 20:00–24:00'],
  [{ weekdays: [3], start: '08:00', end: '08:00' }, 'Wed 08:00–08:00 the next day'],
])('writes %o', (range, text) => {
  expect(rangeText(range)).toBe(text);
});
