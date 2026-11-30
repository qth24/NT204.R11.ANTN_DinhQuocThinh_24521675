"""Persist Alert objects and query them (input of the Report module).

Two interchangeable backends:
  * ``jsonl``  - one alert per line, append-only, flushed after each write;
  * ``sqlite`` - one ``alerts`` table (indexed filter columns + JSON payload).

Time query semantics (same for both, and reused by Report): an alert belongs
to ``[from_ts, to_ts]`` when its ``first_seen`` is inside the interval, bounds
inclusive; a missing bound is unbounded on that side. Results are sorted by
``(first_seen, alert_id)``.

Bad JSONL lines / undecodable rows are skipped and counted in ``warnings``;
they never crash a query.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from abc import ABC, abstractmethod
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from alert.alert_model import Alert, Severity, alert_id_number
from config import AlertStorageConfig

logger = logging.getLogger(__name__)


def in_time_range(alert: Alert, from_ts: float | None, to_ts: float | None) -> bool:
    """Shared inclusive time filter (first_seen inside [from, to])."""
    if from_ts is not None and alert.first_seen < from_ts:
        return False
    if to_ts is not None and alert.first_seen > to_ts:  # noqa: SIM103
        return False
    return True


def matches(
    alert: Alert,
    *,
    from_ts: float | None = None,
    to_ts: float | None = None,
    severity: str | Iterable[str] | None = None,
    min_severity: str | None = None,
    sid: int | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    protocol: str | None = None,
    classtype: str | None = None,
) -> bool:
    """Python predicate used by both backends and by Report."""
    if not in_time_range(alert, from_ts, to_ts):
        return False
    if severity is not None:
        wanted = _severity_names(severity)
        if alert.severity.upper() not in wanted:
            return False
    if min_severity is not None and Severity.parse(alert.severity) < Severity.parse(
        min_severity
    ):
        return False
    if sid is not None and int(alert.sid) != int(sid):
        return False
    if src_ip is not None and alert.src_ip != src_ip:
        return False
    if dst_ip is not None and alert.dst_ip != dst_ip:
        return False
    if protocol is not None and alert.protocol.upper() != str(protocol).upper():
        return False
    if (  # noqa: SIM103
        classtype is not None and (alert.classtype or "unclassified") != classtype
    ):
        return False
    return True


class AlertRepository(ABC):
    """Storage interface shared by the JSONL and SQLite backends."""

    storage_type: str
    path: str

    def __init__(self) -> None:
        self.warnings = 0

    @abstractmethod
    def add(self, alert: Alert) -> None: ...

    def add_many(self, alerts: Iterable[Alert]) -> None:
        for alert in alerts:
            self.add(alert)

    @abstractmethod
    def get(self, alert_id: str) -> Alert | None: ...

    @abstractmethod
    def query(self, **filters: Any) -> list[Alert]: ...

    def count(self, **filters: Any) -> int:
        filters.pop("limit", None)
        return len(self.query(**filters))

    @abstractmethod
    def max_alert_id(self) -> int: ...

    @abstractmethod
    def close(self) -> None: ...

    def __enter__(self) -> AlertRepository:  # noqa: PYI034
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class JsonlAlertRepository(AlertRepository):
    storage_type = "jsonl"

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        # "-" writes to stdout (not queryable); a normal path is append-only.
        self._file: Any = None
        if path != "-":
            parent = Path(path).parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)

    def add(self, alert: Alert) -> None:
        if self._file is None:
            self._file = open(self.path, "a", encoding="utf-8")  # noqa: SIM115
        self._file.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")
        self._file.flush()

    def get(self, alert_id: str) -> Alert | None:
        for alert in self._iter_alerts():
            if alert.alert_id == alert_id:
                return alert
        return None

    def query(self, **filters: Any) -> list[Alert]:
        limit = filters.pop("limit", None)
        result = [alert for alert in self._iter_alerts() if matches(alert, **filters)]
        result.sort(key=lambda a: (a.first_seen, a.alert_id))
        return result[:limit] if limit is not None else result

    def max_alert_id(self) -> int:
        highest = 0
        for alert in self._iter_alerts():
            highest = max(highest, alert_id_number(alert.alert_id))
        return highest

    def _iter_alerts(self) -> Iterable[Alert]:
        if self.path == "-":
            return
        try:
            file = open(self.path, encoding="utf-8", errors="replace")  # noqa: SIM115
        except FileNotFoundError:
            return
        with file:
            for line in file:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    yield Alert.from_dict(record)
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                    self.warnings += 1
                    logger.warning("skip invalid alert line in %s: %s", self.path, exc)

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


class SqliteAlertRepository(AlertRepository):
    storage_type = "sqlite"

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path
        if path != ":memory:":
            parent = Path(path).parent
            if str(parent) not in ("", "."):
                parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                sid INTEGER NOT NULL,
                severity TEXT NOT NULL,
                classtype TEXT,
                protocol TEXT,
                application_protocol TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                count INTEGER NOT NULL,
                data TEXT NOT NULL
            )
            """)
        for column in ("first_seen", "sid", "severity", "src_ip", "dst_ip"):
            self._conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_alerts_{column} "
                f"ON alerts({column})"
            )
        self._conn.commit()

    def add(self, alert: Alert) -> None:
        record = alert.to_dict()
        self._conn.execute(
            """
            INSERT OR REPLACE INTO alerts
                (alert_id, sid, severity, classtype, protocol,
                 application_protocol, src_ip, dst_ip, first_seen, last_seen,
                 count, data)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.alert_id,
                alert.sid,
                alert.severity,
                alert.classtype,
                alert.protocol,
                alert.application_protocol,
                alert.src_ip,
                alert.dst_ip,
                alert.first_seen,
                alert.last_seen,
                alert.count,
                json.dumps(record, ensure_ascii=False),
            ),
        )
        self._conn.commit()

    def get(self, alert_id: str) -> Alert | None:
        row = self._conn.execute(
            "SELECT data FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        return self._decode(row[0]) if row else None

    def query(self, **filters: Any) -> list[Alert]:
        limit = filters.pop("limit", None)
        clauses: list[str] = []
        params: list[Any] = []
        if filters.get("from_ts") is not None:
            clauses.append("first_seen >= ?")
            params.append(filters["from_ts"])
        if filters.get("to_ts") is not None:
            clauses.append("first_seen <= ?")
            params.append(filters["to_ts"])
        if filters.get("sid") is not None:
            clauses.append("sid = ?")
            params.append(int(filters["sid"]))
        if filters.get("src_ip") is not None:
            clauses.append("src_ip = ?")
            params.append(filters["src_ip"])
        if filters.get("dst_ip") is not None:
            clauses.append("dst_ip = ?")
            params.append(filters["dst_ip"])
        if filters.get("protocol") is not None:
            clauses.append("UPPER(protocol) = ?")
            params.append(str(filters["protocol"]).upper())
        if filters.get("classtype") is not None:
            if filters["classtype"] == "unclassified":
                clauses.append("(classtype IS NULL OR classtype = ?)")
                params.append("unclassified")
            else:
                clauses.append("classtype = ?")
                params.append(filters["classtype"])
        if filters.get("severity") is not None:
            names = sorted(_severity_names(filters["severity"]))
            clauses.append(f"severity IN ({', '.join('?' for _ in names)})")
            params.extend(names)

        sql = "SELECT data FROM alerts"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        result = [
            alert
            for (data,) in self._conn.execute(sql, params)
            if (alert := self._decode(data)) is not None and matches(alert, **filters)
        ]
        result.sort(key=lambda a: (a.first_seen, a.alert_id))
        return result[:limit] if limit is not None else result

    def max_alert_id(self) -> int:
        highest = 0
        for (alert_id,) in self._conn.execute("SELECT alert_id FROM alerts"):
            highest = max(highest, alert_id_number(alert_id))
        return highest

    def _decode(self, data: str) -> Alert | None:
        try:
            return Alert.from_dict(json.loads(data))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            self.warnings += 1
            logger.warning("skip invalid alert row in %s: %s", self.path, exc)
            return None

    def close(self) -> None:
        self._conn.close()


def open_repository(config: AlertStorageConfig) -> AlertRepository:
    """Build the repository configured by ``alert.storage``."""
    return open_repository_values(config.type, config.path)


def open_repository_values(storage_type: str, path: str) -> AlertRepository:
    if storage_type == "sqlite":
        return SqliteAlertRepository(path)
    if storage_type == "jsonl":
        return JsonlAlertRepository(path)
    raise ValueError(f"unknown alert storage type: {storage_type!r}")


def _severity_names(value: str | Iterable[str]) -> set[str]:
    values = [value] if isinstance(value, str) else list(value)
    return {str(Severity.parse(item)) for item in values}
