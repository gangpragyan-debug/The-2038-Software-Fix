/* y2038/include/y2038.h */
#ifndef Y2038_TIME64_H
#define Y2038_TIME64_H

#include <limits.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t y2038_time_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(y2038_time_t) == 8, "y2038_time_t must be 64-bit");
#endif

#define Y2038_INT32_MAX INT64_C(2147483647)
#define Y2038_OVERFLOW_EPOCH INT64_C(2147483648)
#define Y2038_SECONDS_PER_DAY INT64_C(86400)

typedef struct y2038_civil_dt {
    int64_t year;
    int month;  /* 1..12 */
    int day;    /* 1..31 */
    int hour;   /* 0..23 */
    int minute; /* 0..59 */
    int second; /* 0..59 */
} y2038_civil_dt_t;

static inline int y2038_is_leap_year(int64_t year) {
    return (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0));
}

static inline int y2038_days_in_month(int64_t year, int month) {
    static const int days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && y2038_is_leap_year(year)) {
        return 29;
    }
    return days[month - 1];
}

static inline y2038_time_t y2038_to_unix64(const y2038_civil_dt_t *dt) {
    int64_t y = dt->year - (dt->month <= 2 ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t m_adj = (uint64_t)(dt->month + (dt->month > 2 ? -3 : 9));
    uint64_t doy = (153U * m_adj + 2U) / 5U + (uint64_t)dt->day - 1U;
    uint64_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    return days * Y2038_SECONDS_PER_DAY
         + (int64_t)dt->hour * 3600
         + (int64_t)dt->minute * 60
         + (int64_t)dt->second;
}

static inline void y2038_from_unix64(y2038_time_t epoch, y2038_civil_dt_t *out) {
    int64_t days = epoch / Y2038_SECONDS_PER_DAY;
    int64_t rem = epoch % Y2038_SECONDS_PER_DAY;
    if (rem < 0) {
        rem += Y2038_SECONDS_PER_DAY;
        days -= 1;
    }
    out->hour = (int)(rem / 3600);
    rem %= 3600;
    out->minute = (int)(rem / 60);
    out->second = (int)(rem % 60);

    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = (uint64_t)(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    uint64_t mp = (5U * doy + 2U) / 153U;
    out->day = (int)(doy - (153U * mp + 2U) / 5U + 1U);
    out->month = (int)(mp + (mp < 10U ? 3U : (uint64_t)-9));
    out->year = y + (out->month <= 2 ? 1 : 0);
}

static inline y2038_time_t y2038_recover_wrapped_int32(int32_t wrapped, y2038_time_t min_valid_epoch) {
    const y2038_time_t period = INT64_C(4294967296);
    y2038_time_t candidate = (y2038_time_t)(uint32_t)wrapped;
    if (candidate < min_valid_epoch) {
        y2038_time_t steps = (min_valid_epoch - candidate + period - 1) / period;
        candidate += steps * period;
    }
    return candidate;
}

#ifdef __cplusplus
}
#endif

#endif /* Y2038_TIME64_H */
