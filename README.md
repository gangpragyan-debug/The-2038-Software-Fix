# Y2038 Solution

A drop-in 64-bit Year 2038 (Y2038) solution providing:

1. **64-bit Epoch & Calendar Library (`y2038/time64.py`)**: Pure integer proleptic Gregorian calendar conversions (`from_unix64`, `to_unix64`, `add_seconds`, `diff_seconds`) avoiding 32-bit `time_t` and platform `mktime`/`gmtime` range limits.
2. **Wrapped `int32` Recovery (`recover_wrapped_int32`)**: Recovers true 64-bit Unix timestamps from signed 32-bit values that wrapped past `2038-01-19T03:14:07Z`.
3. **C99/C11 Header (`y2038/include/y2038.h`)**: Zero-dependency `y2038_time_t` (`int64_t`) header with `_Static_assert` width check and exact 64-bit calendar math.
4. **Static Y2038 Hazard Scanner (`y2038/scanner.py`)**: Scans C/C++, SQL, Python, and JS/TS files for 32-bit timestamp truncation and storage risks.

## Usage

```powershell
# Run tests
python -m unittest discover -s tests -v

# Convert post-2038 timestamp or ISO-8601 UTC date
python -m y2038 convert 2147483648
python -m y2038 convert 2038-01-19T03:14:08Z

# Recover wrapped signed 32-bit epoch
python -m y2038 recover -2147483648

# Scan a codebase for Y2038 hazards
python -m y2038 scan path/to/project
```
