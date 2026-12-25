# Gregorian calendar arithmetic

Use `//calendar:stack_calendar` in Core. The [library](src/lib.rt) needs no
other Core crate. It works on unsigned numbers, allocates nothing, uses no
floating point and knows nothing about time zones or clocks. Every function
takes constant time.

Years, months and days count from 1. The calendar is proleptic: the leap
year rule applies to every year from 1 on, also before 1582. There is no
year 0 and no negative year.

## Range

`is_leap_year`, `days_in_month` and `day_of_year` accept every `u32` year.
The functions that count days accept the years 1 to 400000 (`MAX_YEAR`),
which are the day numbers 1 to 146097000 (`MAX_DAY`). Inside that range
every sum and product stays far below 2^32. `days_before_year` states the
range as a `requires`. The other functions report a date or a number
outside the range with `false`.

## Functions

| Call | Result |
| --- | --- |
| `is_leap_year(2024)` | `true` |
| `is_leap_year(1900)` | `false` |
| `days_in_month(2024, 2)` | `(29, true)` |
| `days_in_month(2023, 13)` | `(0, false)` |
| `is_valid_date(2023, 2, 29)` | `false` |
| `days_before_year(1970)` | `719162` |
| `day_of_year(2024, 3, 1)` | `(61, true)` |
| `days_from_civil(1970, 1, 1)` | `(719163, true)` |
| `days_from_civil(2026, 12, 25)` | `(739975, true)` |
| `weekday(739975)` | `4`, a Friday |
| `civil_from_days(739975)` | `(2026, 12, 25, true)` |
| `civil_from_days(0)` | `(0, 0, 0, false)` |

The day number of 0001-01-01 is 1, and each later day has the next
number. Python's `date.toordinal()` gives the same numbers. Subtract
719163 to count days from 1970-01-01. `weekday` returns 0 for Monday
up to 6 for Sunday.

```rust
use stack_calendar::{civil_from_days, days_from_civil, weekday};

let (number, valid) = days_from_civil(2024, 2, 29);     // (738945, true)
let day_of_week = weekday(number);                      // 3, a Thursday
let (year, month, day, found) = civil_from_days(number + 1); // (2024, 3, 1, true)
```

Check the flag before using a result. A failed call returns zeros.

## What the contracts promise

The definitions are in [specs/Defs.antt](specs/Defs.antt). They are
written to be read, not to be fast.

| Function | Contract |
| --- | --- |
| `is_leap_year` | True exactly when 4 divides the year and 100 does not, or 400 divides it. |
| `days_in_month` | The flag is true exactly for months 1 to 12. The count is `month_length`: 28 or 29 for February by the leap rule, 30 for April, June, September and November, 31 for the others, 0 for a bad month. |
| `is_valid_date` | True exactly for `ValidDate`: a year from 1 to 400000, a month from 1 to 12, a day from 1 to the length of that month. |
| `days_before_year` | For a year from 1 to 400000, the result is `days_in_years (year - 1)`, which adds 365 or 366 for each earlier year, one year at a time. |
| `day_of_year` | The flag is true exactly for a real month and day. The position is then the day plus the lengths of the earlier months, added one month at a time. It lies between 1 and the length of the year. |
| `days_from_civil` | The flag is true exactly for `ValidDate`. The number is then the days in the earlier years plus the position in the year. It lies between 1 and 146097000. |
| `weekday` | `(number + 6) % 7`, for every `u32`. |
| `civil_from_days` | The flag is true exactly for numbers 1 to 146097000. The date is then valid, it has the given day number, and it is the only valid date with that number. |

`days_before_year` computes `365 * y + y / 4 - y / 100 + y / 400` with
`y = year - 1`. The proof that this equals the year by year sum is the
induction lemma `days_in_years-closed`.

The two conversions are inverses in both directions. From a number to a
date and back is the `inverse` clause of `civil_from_days`. From a date to
a number and back follows from its `only` clause. Both are proved for all
inputs as `number_round_trip` and `date_round_trip` in the
[tests](tests/src/main.rt).

## Lemmas for other crates

Import them from `Rattle.stack_calendar.specs.Lemmas.NAME`.

| File | Lemmas |
| --- | --- |
| [lemmas/Years.antt](lemmas/Years.antt) | `days_in_years-closed`: the year by year sum equals the closed form. |
| [lemmas/Days.antt](lemmas/Days.antt) | `day_number-injective`: two valid dates with the same day number are the same date. `day_number-increasing`: a date of an earlier year has a smaller number. `ordinal-bounds`, `ordinal-injective`, `months-mono`, `months-year` (twelve months are the whole year), `year-gap`. |
| [lemmas/Weekdays.antt](lemmas/Weekdays.antt) | `first_day-monday`: 0001-01-01 is a Monday under `weekday`. `weekday-next` and `weekday-week`: the days follow each other in a cycle of seven. |

## What the contracts do not cover

- That the definitions match the real calendar. The specs state the leap
  rule, the month lengths and "day 1 is a Monday" as definitions. The
  Python check below compares them with `datetime`.
- History. Dates before the calendar's adoption (1582 or later, by country)
  are computed by the same rule, as ISO 8601 does.
- Years above 400000, the year 0 and years before it.
- Time of day, time zones, leap seconds, week numbers.
- `day_number-increasing` is proved across years only. Inside one year the
  lemmas give that different dates have different numbers, not their order.

## Check the examples

From the Core root, run `python3 -B calendar/tests/reference.py`. The
[Python model](tests/reference.py) builds every expected value from
`datetime` and `calendar`, and uses the 400 year cycle for years that
`datetime` does not have. It checks that the
[168 generated cases](tests/src/cases.rt) are current. It also runs a line
for line port of the library against `datetime` on all 3652059 days of the
years 1 to 9999, and against the cycle model on 14285 later days. Use
`--emit` to print the cases. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the test binary
and the negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //calendar/tests:calendar_vectors
bash calendar/tests/negative.sh
```

The [test binary](tests/src/main.rt) returns 0 when all 171 checks pass, or
the number of the first failing case. Its three proved functions are the
two round trips and "day 1 is a Monday".

The [wrong copy](tests/wrong/src/lib.rt) of `days_before_year` uses the
Julian rule, a leap year every 4 years. It is first wrong for the year 101.
The negative check requires its `sum` postcondition alone to stay open.
