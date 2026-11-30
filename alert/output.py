"""Short human-readable rendering of one Alert.

``format_alert`` is pure (Alert -> str). ``AlertOutput`` decides where the
line goes: console (``alert.console.enabled``) and/or ``alert.output_file``.
The Manager emits a line only when the group is written to the repository.
"""

from __future__ import annotations

from pathlib import Path
from typing import IO, TextIO

from alert.alert_model import Alert, iso_utc


def format_alert(alert: Alert) -> str:
    app = f"/{alert.application_protocol}" if alert.application_protocol else ""
    first = iso_utc(alert.first_seen, compact=True)
    last = iso_utc(alert.last_seen, compact=True)
    return (
        f"[{alert.severity}] {alert.alert_id} sid={alert.sid} "
        f'"{alert.msg}" {alert.src_ip} -> {alert.dst_ip} '
        f"{alert.protocol}{app} x{alert.count} ({first}..{last})"
    )


class AlertOutput:
    """Context manager writing formatted alerts to console and/or a file."""

    def __init__(
        self,
        console_enabled: bool = True,
        output_file: str | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self.console_enabled = console_enabled
        self.output_file = output_file
        self.stream = stream
        self.count = 0
        self._file: IO[str] | None = None

    def __enter__(self) -> AlertOutput:  # noqa: PYI034
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def emit(self, alert: Alert) -> None:
        line = format_alert(alert)
        if self.console_enabled:
            print(line, file=self.stream)
        if self.output_file:
            if self._file is None:
                parent = Path(self.output_file).parent
                if str(parent) not in ("", "."):
                    parent.mkdir(parents=True, exist_ok=True)
                self._file = open(  # noqa: SIM115
                    self.output_file, "a", encoding="utf-8"
                )
            self._file.write(line + "\n")
            self._file.flush()
        self.count += 1

    def emit_many(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            self.emit(alert)

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
