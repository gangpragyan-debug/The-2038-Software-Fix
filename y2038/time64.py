# y2038/time64.py
"""Pure 64-bit UTC epoch and proleptic Gregorian calendar arithmetic.

Avoids 32-bit time_t, platform struct tm, and CRT mktime/gmtime range limits
(such as Windows MSVCRT negative/32-bit epoch restrictions) using Howard Hinnant's
exact civil-from-days and days-from-civil algorithms over arbitrary 64-bit integers.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

INT32_MIN = -(1 << 31)
INT32_MAX = (1 << 31) - 1
UINT32_MAX = (1 << 32) - 1
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

# First second that overflows signed 32-bit time_t: 2038-01-19T03:14:08Z
Y2038_OVERFLOW_EPOCH = INT32_MAX + 1

SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 3600
SECONDS_PER_DAY = 86400

_ISO_UTC_RE = re.compile(
    r"^([+-]?\d{4,})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:Z|\+00:00)?$"
)


@dataclass(frozen=True, slots=True)
class CivilDateTime:
    """UTC civil date-time representation without 32-bit or year-9999 limits."""

    year: int
    month: int
    day: int
    hour: int = 0
    minute: int = 0
    second: int = 0

    def __post_init__(self) -> None:
        if not 1 <= self.month <= 12:
            raise ValueError(f"month out of range 1..12: {self.month}")
        max_day = days_in_month(self.year, self.month)
        if not 1 <= self.day <= max_day:
            raise ValueError(
                f"day out of range 1..{max_day} for {self.year:04d}-{self.month:02d}: {self.day}"
            )
        if not 0 <= self.hour <= 23:
            raise ValueError(f"hour out of range 0..23: {self.hour}")
        if not 0 <= self.minute <= 59:
            raise ValueError(f"minute out of range 0..59: {self.minute}")
        if not 0 <= self.second <= 59:
            raise ValueError(f"second out of range 0..59: {self.second}")

    def to_iso8601(self) -> str:
        """Format as UTC ISO-8601 string (YYYY-MM-DDTHH:MM:SSZ)."""
        sign = "-" if self.year < 0 else ""
        abs_year = abs(self.year)
        return (
            f"{sign}{abs_year:04d}-{self.month:02d}-{self.day:02d}"
            f"T{self.hour:02d}:{self.minute:02d}:{self.second:02d}Z"
        )

    @classmethod
    def from_iso8601(cls, text: str) -> CivilDateTime:
        """Parse an ISO-8601 UTC timestamp string into CivilDateTime."""
        match = _ISO_UTC_RE.match(text.strip())
        if not match:
            raise ValueError(f"invalid ISO-8601 UTC string: {text!r}")
        year, month, day, hour, minute, second = (int(g) for g in match.groups())
        return cls(year, month, day, hour, minute, second)


def is_leap_year(year: int) -> bool:
    """Return True if year is a leap year in the proleptic Gregorian calendar."""
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def days_in_month(year: int, month: int) -> int:
    """Return number of days in the given Gregorian month (1..12)."""
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    if month == 2:
        return 29 if is_leap_year(year) else 28
    raise ValueError(f"invalid month: {month}")


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Convert Gregorian date to days since 1970-01-01 (Hinnant algorithm)."""
    y = year - (1 if month <= 2 else 0)
    era = y // 400 if y >= 0 else (y - 399) // 400
    yoe = y - era * 400
    m_adj = month + (-3 if month > 2 else 9)
    doy = (153 * m_adj + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _civil_from_days(days_since_epoch: int) -> tuple[int, int, int]:
    """Convert days since 1970-01-01 to (year, month, day) (Hinnant algorithm)."""
    z = days_since_epoch + 719468
    era = z // 146097 if z >= 0 else (z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + (3 if mp < 10 else -9)
    year = y + (1 if month <= 2 else 0)
    return year, month, day


def _require_int64(value: int, name: str = "timestamp") -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}")
    if not INT64_MIN <= value <= INT64_MAX:
        raise OverflowError(f"{name} out of signed 64-bit range: {value}")
    return value


def to_unix64(dt: CivilDateTime) -> int:
    """Convert a CivilDateTime to signed 64-bit Unix seconds since 1970-01-01T00:00:00Z."""
    days = _days_from_civil(dt.year, dt.month, dt.day)
    epoch = (
        days * SECONDS_PER_DAY
        + dt.hour * SECONDS_PER_HOUR
        + dt.minute * SECONDS_PER_MINUTE
        + dt.second
    )
    return _require_int64(epoch, "unix64")


def from_unix64(epoch_seconds: int) -> CivilDateTime:
    """Convert signed 64-bit Unix seconds to CivilDateTime without Y2038 limits."""
    ts = _require_int64(epoch_seconds, "epoch_seconds")
    days, rem = divmod(ts, SECONDS_PER_DAY)
    hour, rem = divmod(rem, SECONDS_PER_HOUR)
    minute, second = divmod(rem, SECONDS_PER_MINUTE)
    year, month, day = _civil_from_days(days)
    return CivilDateTime(year, month, day, hour, minute, second)


def add_seconds(epoch_seconds: int, delta_seconds: int) -> int:
    """Add delta_seconds to a 64-bit Unix timestamp with explicit int64 bounds check."""
    base = _require_int64(epoch_seconds, "epoch_seconds")
    delta = _require_int64(delta_seconds, "delta_seconds")
    return _require_int64(base + delta, "result")


def diff_seconds(end_epoch: int, start_epoch: int) -> int:
    """Return signed 64-bit difference (end_epoch - start_epoch)."""
    end = _require_int64(end_epoch, "end_epoch")
    start = _require_int64(start_epoch, "start_epoch")
    return end - start


def is_y2038_safe_int32(epoch_seconds: int) -> bool:
    """Return True only if epoch_seconds fits in signed 32-bit time_t."""
    ts = _require_int64(epoch_seconds, "epoch_seconds")
    return INT32_MIN <= ts <= INT32_MAX


def recover_wrapped_int32(
    signed_int32_value: int, *, min_valid_epoch: int = 0
) -> int:
    """Recover the true 64-bit Unix timestamp from a wrapped signed 32-bit value.

    When a 32-bit signed counter wraps on 2038-01-19T03:14:08Z, values become
    negative (-2147483648.. -1). Adding 2^32 shifts the window to [0, 4294967295]
    (1970-01-01 through 2106-02-07). For later epochs, advances in multiples of 2^32
    until the timestamp is >= min_valid_epoch.
    """
    if not INT32_MIN <= signed_int32_value <= INT32_MAX:
        raise ValueError(
            f"expected signed 32-bit integer in [{INT32_MIN}, {INT32_MAX}], got {signed_int32_value}"
        )
    _require_int64(min_valid_epoch, "min_valid_epoch")
    period = 1 << 32
    candidate = signed_int32_value & UINT32_MAX
    if candidate < min_valid_epoch:
        steps = (min_valid_epoch - candidate + period - 1) // period
        candidate += steps * period
    return _require_int64(candidate, "recovered_epoch")
