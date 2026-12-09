# y2038/scanner.py
"""Static codebase and SQL schema scanner for Year 2038 (Y2038) hazards."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Iterable, Iterator


@dataclass(frozen=True, slots=True)
class ScanRule:
    """Declarative pattern rule for detecting Y2038 risks."""

    rule_id: str
    severity: str
    extensions: frozenset[str]
    pattern: re.Pattern[str]
    message: str
    remediation: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A single Y2038 hazard detected in source or schema text."""

    file: str
    line: int
    rule_id: str
    severity: str
    snippet: str
    message: str
    remediation: str


_C_EXTS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"})
_SQL_EXTS = frozenset({".sql"})
_PY_EXTS = frozenset({".py"})
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"})

RULES: tuple[ScanRule, ...] = (
    ScanRule(
        rule_id="C_TIME32_TYPE",
        severity="high",
        extensions=_C_EXTS,
        pattern=re.compile(r"\b(__time32_t|_time32|time32_t|int32_t\s+\w*(?:time|epoch|ts|stamp|sec)\w*|long\s+\w*(?:time|epoch|ts|stamp)\w*)\b"),
        message="Explicit 32-bit or platform-long timestamp storage overflows on 2038-01-19.",
        remediation="Use int64_t or y2038_time_t (from y2038.h) instead of 32-bit/long types.",
    ),
    ScanRule(
        rule_id="C_TIME_T_CAST_32",
        severity="high",
        extensions=_C_EXTS,
        pattern=re.compile(r"\(\s*(?:int|int32_t|long|unsigned\s+int)\s*\)\s*(?:time\s*\(|[\w>-]*\b(?:time|epoch|ts)\b)"),
        message="Narrowing cast of timestamp to 32-bit int/long truncates post-2038 epochs.",
        remediation="Cast to int64_t / y2038_time_t and format with PRId64.",
    ),
    ScanRule(
        rule_id="C_ATOI_TIMESTAMP",
        severity="medium",
        extensions=_C_EXTS,
        pattern=re.compile(r"\batoi\s*\([^)]*(?:time|epoch|ts|stamp|date)"),
        message="atoi() returns 32-bit int and overflows on Unix timestamps >= 2147483648.",
        remediation="Parse epoch strings with strtoll(s, &end, 10) into int64_t.",
    ),
    ScanRule(
        rule_id="C_PRINTF_LD_TIME",
        severity="medium",
        extensions=_C_EXTS,
        pattern=re.compile(r'%[0-9.]*l[du]\b[^;\n]*(?:time|epoch|ts)\b'),
        message="printf %ld/%lu assumes 32-bit long on LLP64 platforms (e.g. Windows x64).",
        remediation='Use "%" PRId64 from <inttypes.h> with (int64_t) cast.',
    ),
    ScanRule(
        rule_id="SQL_INT32_TIMESTAMP",
        severity="high",
        extensions=_SQL_EXTS,
        pattern=re.compile(
            r"\b\w*(?:time|epoch|created|updated|expires|deleted|timestamp)\w*\s+(?:INT|INTEGER|INT4|MEDIUMINT|SMALLINT)\b",
            re.IGNORECASE,
        ),
        message="32-bit SQL integer column storing Unix timestamps overflows in 2038.",
        remediation="Migrate column type to BIGINT / INT8 (64-bit signed integer).",
    ),
    ScanRule(
        rule_id="SQL_MYSQL_TIMESTAMP",
        severity="high",
        extensions=_SQL_EXTS,
        pattern=re.compile(r"\bTIMESTAMP(?:\s*\(\s*\d+\s*\))?\b", re.IGNORECASE),
        message="MySQL/MariaDB TIMESTAMP is limited to 1970-01-01..2038-01-19 (32-bit UTC).",
        remediation="Use DATETIME(6) or BIGINT epoch milliseconds/seconds (or TIMESTAMPTZ in PostgreSQL).",
    ),
    ScanRule(
        rule_id="PY_STRUCT_PACK_32_TIME",
        severity="high",
        extensions=_PY_EXTS,
        pattern=re.compile(r"""struct\.(?:pack|unpack|Struct)\(\s*['"][<>!=@]?[iIlL]+['"][^\n]*(?:time|epoch|ts|stamp)?"""),
        message="32-bit struct pack/unpack format ('i'/'I'/'l') overflows or truncates timestamps >= 2038/2106.",
        remediation="Use 64-bit signed format 'q' (e.g. '<q' or '>q') with y2038.time64.",
    ),
    ScanRule(
        rule_id="JS_BITWISE_32_TRUNCATION",
        severity="high",
        extensions=_JS_EXTS,
        pattern=re.compile(
            r"(?:Date\.now\(\)\s*/\s*1000\s*\)?|\b\w*(?:epoch|unix|ts|timeSec)\w*\s*\)?)\s*(?:\|\s*0|>>\s*0|>>>\s*0)|\bInt32Array\b[^\n]*(?:time|epoch|ts)"
        ),
        message="Bitwise '| 0' / '>> 0' or Int32Array coerces JS numbers to 32-bit signed integers (Y2038 overflow).",
        remediation="Use Math.trunc() / BigInt64Array / BigInt for integer Unix seconds.",
    ),
)

SUPPORTED_EXTENSIONS = frozenset().union(*(rule.extensions for rule in RULES))
DEFAULT_IGNORED_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"})


def scan_text(text: str, *, filename: str = "<memory>", extension: str | None = None) -> list[Finding]:
    """Scan source or SQL text for Y2038 hazards using extension-matched rules."""
    ext = (extension if extension is not None else Path(filename).suffix).lower()
    active_rules = [rule for rule in RULES if ext in rule.extensions]
    if not active_rules:
        return []

    findings: list[Finding] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        for rule in active_rules:
            if rule.pattern.search(raw_line):
                findings.append(
                    Finding(
                        file=filename,
                        line=line_no,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        snippet=stripped[:160],
                        message=rule.message,
                        remediation=rule.remediation,
                    )
                )
    return findings


def _iter_source_files(root: Path, ignore_dirs: frozenset[str]) -> Iterator[Path]:
    if root.is_file():
        if root.suffix.lower() in SUPPORTED_EXTENSIONS:
            yield root
        return
    for item in sorted(root.iterdir()):
        if item.is_dir():
            if item.name not in ignore_dirs:
                yield from _iter_source_files(item, ignore_dirs)
        elif item.is_file() and item.suffix.lower() in SUPPORTED_EXTENSIONS:
            yield item


def scan_path(
    target: str | Path, *, ignore_dirs: Iterable[str] = DEFAULT_IGNORED_DIRS
) -> list[Finding]:
    """Recursively scan a file or directory for Y2038 hazards."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"scan target does not exist: {root}")
    ignored = frozenset(ignore_dirs)
    findings: list[Finding] = []
    for file_path in _iter_source_files(root, ignored):
        content = file_path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_text(content, filename=str(file_path)))
    return findings
