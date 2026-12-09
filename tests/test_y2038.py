# tests/test_y2038.py
"""Unit tests for Y2038 64-bit time conversions, wrap recovery, and scanner."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from y2038 import (
    INT32_MAX,
    INT32_MIN,
    UINT32_MAX,
    Y2038_OVERFLOW_EPOCH,
    CivilDateTime,
    add_seconds,
    diff_seconds,
    from_unix64,
    is_y2038_safe_int32,
    recover_wrapped_int32,
    scan_path,
    scan_text,
    to_unix64,
)
from y2038.__main__ import main as cli_main


class TestTime64(unittest.TestCase):
    def test_y2038_exact_boundary_and_overflow(self) -> None:
        last_int32 = from_unix64(INT32_MAX)
        self.assertEqual(last_int32.to_iso8601(), "2038-01-19T03:14:07Z")
        self.assertEqual(to_unix64(last_int32), INT32_MAX)
        self.assertTrue(is_y2038_safe_int32(INT32_MAX))

        first_overflow = from_unix64(Y2038_OVERFLOW_EPOCH)
        self.assertEqual(first_overflow.to_iso8601(), "2038-01-19T03:14:08Z")
        self.assertEqual(to_unix64(first_overflow), Y2038_OVERFLOW_EPOCH)
        self.assertFalse(is_y2038_safe_int32(Y2038_OVERFLOW_EPOCH))

    def test_uint32_boundary_and_far_future(self) -> None:
        dt_2106 = from_unix64(UINT32_MAX + 1)
        self.assertEqual(dt_2106.to_iso8601(), "2106-02-07T06:28:16Z")
        self.assertEqual(to_unix64(dt_2106), 4294967296)

        dt_9999 = CivilDateTime.from_iso8601("9999-12-31T23:59:59Z")
        epoch_9999 = to_unix64(dt_9999)
        self.assertEqual(epoch_9999, 253402300799)
        self.assertEqual(from_unix64(epoch_9999), dt_9999)

        dt_10000 = CivilDateTime(10000, 1, 1, 0, 0, 0)
        self.assertEqual(from_unix64(to_unix64(dt_10000)), dt_10000)

    def test_negative_and_pre_epoch_dates(self) -> None:
        min_int32_dt = from_unix64(INT32_MIN)
        self.assertEqual(min_int32_dt.to_iso8601(), "1901-12-13T20:45:52Z")
        self.assertEqual(to_unix64(min_int32_dt), INT32_MIN)

        unix_epoch = from_unix64(0)
        self.assertEqual(unix_epoch.to_iso8601(), "1970-01-01T00:00:00Z")

        one_sec_before = from_unix64(-1)
        self.assertEqual(one_sec_before.to_iso8601(), "1969-12-31T23:59:59Z")
        self.assertEqual(to_unix64(one_sec_before), -1)

    def test_leap_year_century_rules(self) -> None:
        leap_2000 = CivilDateTime(2000, 2, 29, 12, 0, 0)
        self.assertEqual(from_unix64(to_unix64(leap_2000)), leap_2000)

        leap_2040 = CivilDateTime(2040, 2, 29, 0, 0, 0)
        self.assertEqual(from_unix64(to_unix64(leap_2040)), leap_2040)

        with self.assertRaises(ValueError):
            CivilDateTime(2100, 2, 29, 0, 0, 0)

    def test_arithmetic_and_int64_bounds(self) -> None:
        after = add_seconds(INT32_MAX, 1)
        self.assertEqual(after, Y2038_OVERFLOW_EPOCH)
        self.assertEqual(diff_seconds(after, INT32_MAX), 1)

        with self.assertRaises(OverflowError):
            add_seconds((1 << 63) - 1, 1)

    def test_recover_wrapped_int32(self) -> None:
        self.assertEqual(recover_wrapped_int32(INT32_MIN), Y2038_OVERFLOW_EPOCH)
        self.assertEqual(recover_wrapped_int32(-1), UINT32_MAX)
        self.assertEqual(
            recover_wrapped_int32(0, min_valid_epoch=UINT32_MAX + 1),
            UINT32_MAX + 1,
        )


class TestScanner(unittest.TestCase):
    def test_detects_c_sql_python_js_hazards(self) -> None:
        c_findings = scan_text(
            "int32_t expiry_time = (int)time(NULL);\n"
            "int parsed = atoi(epoch_str);\n"
            'printf("%ld", (long)epoch_ts);\n',
            filename="legacy.c",
        )
        rule_ids = {f.rule_id for f in c_findings}
        self.assertIn("C_TIME32_TYPE", rule_ids)
        self.assertIn("C_TIME_T_CAST_32", rule_ids)
        self.assertIn("C_ATOI_TIMESTAMP", rule_ids)
        self.assertIn("C_PRINTF_LD_TIME", rule_ids)

        sql_findings = scan_text(
            "CREATE TABLE events (created_epoch INT NOT NULL, updated_at TIMESTAMP);",
            filename="schema.sql",
        )
        self.assertEqual(
            {f.rule_id for f in sql_findings},
            {"SQL_INT32_TIMESTAMP", "SQL_MYSQL_TIMESTAMP"},
        )

        py_findings = scan_text(
            "buf = struct." + "pack('<I', int(epoch_ts))",
            filename="pack.py",
        )
        self.assertEqual([f.rule_id for f in py_findings], ["PY_STRUCT_PACK_32_TIME"])

        js_findings = scan_text(
            "const sec = (Date.now() / 1000) | 0;",
            filename="clock.js",
        )
        self.assertEqual([f.rule_id for f in js_findings], ["JS_BITWISE_32_TRUNCATION"])

    def test_scan_path_ignores_git_and_reports_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "bad.c").write_text("int32_t epoch_time = 0;", encoding="utf-8")
            (root / "safe.py").write_text("import struct\nbuf = struct.pack('<q', 2147483648)\n", encoding="utf-8")
            findings = scan_path(root)
            self.assertEqual(findings, [])

    def test_cli_commands(self) -> None:
        self.assertEqual(cli_main(["convert", "2147483648"]), 0)
        self.assertEqual(cli_main(["convert", "2038-01-19T03:14:08Z"]), 0)
        self.assertEqual(cli_main(["recover", "-2147483648"]), 0)


if __name__ == "__main__":
    unittest.main()
