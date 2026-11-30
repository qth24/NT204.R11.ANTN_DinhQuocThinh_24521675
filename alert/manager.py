"""AlertManager: validate -> severity -> filter -> aggregate -> store.

Input:  one Detection Event dict from the BT3 engine (or a detections.jsonl).
Output: ProcessResult per event + statistics; closed Alerts go to the
        repository and the optional console/file output.

Every ``process`` call is wrapped in try/except: one bad event can never stop
the run. ``flush()`` must be called at the end of a run to write the groups
still open (end of PCAP, Ctrl+C, end of offline ingest).
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from alert.aggregator import AlertAggregator
from alert.alert_model import Alert, format_alert_id
from alert.filters import AlertFilter
from alert.output import AlertOutput
from alert.repository import AlertRepository
from alert.severity import SeverityMapper
from alert.validator import DetectionEventValidator
from config import AlertConfig

logger = logging.getLogger(__name__)


@dataclass
class ProcessResult:
    """Outcome of one Detection Event."""

    status: str  # accepted | partial | filtered | rejected
    reasons: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)


@dataclass
class AlertStats:
    received: int = 0
    accepted: int = 0
    partial: int = 0
    rejected: int = 0
    filtered: int = 0
    internal_errors: int = 0
    groups_opened: int = 0
    groups_closed: int = 0
    groups_evicted: int = 0
    aggregated_events: int = 0
    alerts_written: int = 0
    rejected_reasons: Counter[str] = field(default_factory=Counter)
    filtered_reasons: Counter[str] = field(default_factory=Counter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "received": self.received,
            "accepted": self.accepted,
            "partial": self.partial,
            "rejected": self.rejected,
            "filtered": self.filtered,
            "internal_errors": self.internal_errors,
            "groups_opened": self.groups_opened,
            "groups_closed": self.groups_closed,
            "groups_evicted": self.groups_evicted,
            "aggregated_events": self.aggregated_events,
            "alerts_written": self.alerts_written,
            "rejected_reasons": dict(sorted(self.rejected_reasons.items())),
            "filtered_reasons": dict(sorted(self.filtered_reasons.items())),
        }


class AlertManager:
    def __init__(
        self,
        config: AlertConfig,
        repository: AlertRepository,
        output: AlertOutput | None = None,
    ) -> None:
        self.config = config
        self.repository = repository
        self.output = output
        self.validator = DetectionEventValidator()
        self.mapper = SeverityMapper(config.severity_map, config.default_severity)
        self.filter = AlertFilter(config.filter)
        # Continue the sequence from the repository so a new run never collides.
        self._next_id = repository.max_alert_id() + 1
        self.aggregator = AlertAggregator(
            config.aggregation, self._new_alert_id, max_refs=config.max_refs
        )
        self.stats = AlertStats()

    def _new_alert_id(self) -> str:
        alert_id = format_alert_id(self._next_id)
        self._next_id += 1
        return alert_id

    def process(self, detection: Any) -> ProcessResult:
        """Handle one Detection Event; never raises."""
        self.stats.received += 1
        try:
            validation = self.validator.validate(detection)
            if validation.status == "rejected" or validation.detection is None:
                self.stats.rejected += 1
                for reason in validation.reasons:
                    self.stats.rejected_reasons[reason] += 1
                return ProcessResult("rejected", list(validation.reasons))

            normalized = validation.detection
            severity, severity_reasons = self.mapper.map(normalized.get("priority"))
            reasons = list(validation.reasons)
            for reason in severity_reasons:
                if reason not in reasons:
                    reasons.append(reason)

            filter_reason = self.filter.check(normalized, severity)
            if filter_reason is not None:
                self.stats.filtered += 1
                self.stats.filtered_reasons[filter_reason] += 1
                return ProcessResult("filtered", [filter_reason])

            status = validation.status  # severity_defaulted does not degrade it
            if status == "partial":
                self.stats.partial += 1
                result_status = "partial"
            else:
                self.stats.accepted += 1
                result_status = "accepted"
            self.stats.aggregated_events += 1
            closed = self.aggregator.add(normalized, str(severity), status, reasons)
            self._write(closed)
            self._sync_group_stats()
            return ProcessResult(result_status, reasons, [a.alert_id for a in closed])
        except Exception:  # one bad event must never stop the whole run
            self.stats.internal_errors += 1
            logger.exception("alert manager failed on one detection event")
            return ProcessResult("rejected", ["internal_error"])

    def flush(self) -> list[Alert]:
        """Close and write every group still open; call at end of run."""
        try:
            closed = self.aggregator.flush()
        except Exception:  # pragma: no cover - defensive
            self.stats.internal_errors += 1
            logger.exception("alert manager flush failed")
            closed = []
        self._write(closed)
        self._sync_group_stats()
        return closed

    def summary(self) -> dict[str, Any]:
        return self.stats.to_dict()

    def summary_text(self) -> str:
        stats = self.stats
        lines = [
            f"alerts received   : {stats.received}",
            (f"alerts accepted   : {stats.accepted} " f"(partial={stats.partial})"),
            (
                f"alerts rejected   : {stats.rejected} "
                f"({_format_counter(stats.rejected_reasons)})"
            ),
            (
                f"alerts filtered   : {stats.filtered} "
                f"({_format_counter(stats.filtered_reasons)})"
            ),
            (
                f"groups            : opened={stats.groups_opened} "
                f"closed={stats.groups_closed} evicted={stats.groups_evicted}"
            ),
            f"alerts written    : {stats.alerts_written}",
        ]
        if stats.internal_errors:
            lines.append(f"internal errors   : {stats.internal_errors}")
        return "\n".join(lines)

    def _write(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            try:
                self.repository.add(alert)
            except Exception:
                self.stats.internal_errors += 1
                logger.exception("cannot write alert %s", alert.alert_id)
                continue
            self.stats.alerts_written += 1
            if self.output is not None:
                try:
                    self.output.emit(alert)
                except Exception:  # output must never lose the stored alert
                    self.stats.internal_errors += 1
                    logger.exception("cannot emit alert %s", alert.alert_id)

    def _sync_group_stats(self) -> None:
        self.stats.groups_opened = self.aggregator.groups_opened
        self.stats.groups_closed = self.aggregator.groups_closed
        self.stats.groups_evicted = self.aggregator.groups_evicted


def _format_counter(counter: Counter[str]) -> str:
    return ", ".join(f"{key}={value}" for key, value in sorted(counter.items())) or "-"
