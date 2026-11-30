"""BT2 settings: default values, config file loading and CLI overrides.

Every threshold of the Decoder, Preprocessor and Flow Tracker lives here so
nothing is hard-coded in the stages.

Input:  optional config file (.json, or .yaml/.yml when PyYAML is installed)
        + "section.key=value" overrides from the CLI (``--set``).
Output: an immutable ``Config`` object.

Priority (lowest -> highest): defaults below < config file < CLI overrides.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from typing import Any

POLICIES = ("mark", "drop")
PORTLESS_MODES = ("skip", "zero")
SEVERITY_NAMES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
STORAGE_TYPES = ("jsonl", "sqlite")
TIME_BUCKETS = ("hour", "minute")
AGGREGATION_KEY_FIELDS = (
    "sid",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "application_protocol",
)


class ConfigError(ValueError):
    """Invalid config file, unknown key or out-of-range value."""


@dataclass(frozen=True)
class DecoderConfig:
    """decoder.*"""

    enabled: bool = True
    # Bodies longer than this are cut before decoding (status "partial").
    max_body_bytes: int = 65536


@dataclass(frozen=True)
class PreprocessConfig:
    """preprocess.*"""

    enabled: bool = True
    # What to do with invalid events / unsupported protocols: "mark" or "drop".
    on_invalid: str = "mark"
    on_unsupported: str = "mark"
    # Still write dropped events to events.jsonl (they never reach the tracker).
    log_dropped: bool = True


@dataclass(frozen=True)
class FlowConfig:
    """flow.*  (all durations in seconds of *packet* time)"""

    enabled: bool = True
    tcp_idle_timeout: float = 300.0
    udp_idle_timeout: float = 60.0
    # Keep CLOSED/RESET flows a little longer to absorb the last ACK.
    closed_linger: float = 5.0
    # Upper bound of the active table; the least recently seen flow is evicted.
    max_active_flows: int = 100000
    # Packets without ports (ICMP, UNKNOWN...): "skip" = no flow, "zero" = port 0.
    portless: str = "skip"
    # Minimum packet-time gap between two expiry sweeps (0 = every packet).
    sweep_interval: float = 1.0


@dataclass(frozen=True)
class EngineConfig:
    """engine.*  (BT3 signature engine)"""

    enabled: bool = True
    # Rule files or directories (*.rules); the CLI --rules replaces this list.
    rule_files: tuple[str, ...] = ()
    # Whole files (path or basename) / single sids that are switched off.
    disabled_rule_files: tuple[str, ...] = ()
    disabled_sids: tuple[int, ...] = ()
    # Harmless keywords: accepted and ignored with a warning.
    ignorable_keywords: tuple[str, ...] = ("reference", "metadata", "gid")
    # False (default): every rule matching an event is reported.
    stop_on_first_match: bool = False
    # Payload bytes kept in the event / matched (longer payloads are cut).
    max_payload_bytes: int = 65535
    # Write the payload as payload_b64 in events.jsonl.
    log_payload: bool = True
    # Max start positions tried for relative content (distance/within).
    max_content_backtrack: int = 1000
    # Priority of rules without "priority" (0 = leave it null).
    default_priority: int = 0
    # dsize:N<>M includes the bounds (True) or not (False).
    dsize_range_inclusive: bool = True


@dataclass(frozen=True)
class AlertFilterConfig:
    """alert.filter.*"""

    min_severity: str = "LOW"
    # suppress wins over include when a SID appears in both lists.
    suppress_sids: tuple[int, ...] = ()
    include_sids: tuple[int, ...] = ()  # empty = no restriction
    src_ips: tuple[str, ...] = ()  # single IP or CIDR
    dst_ips: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()  # TCP / UDP


@dataclass(frozen=True)
class AlertAggregationConfig:
    """alert.aggregation.*  (window anchored on the group first_seen)"""

    enabled: bool = True
    window_seconds: float = 60.0
    key_fields: tuple[str, ...] = ("sid", "src_ip", "dst_ip")
    max_open_groups: int = 10000


@dataclass(frozen=True)
class AlertStorageConfig:
    """alert.storage.*"""

    type: str = "jsonl"  # jsonl | sqlite
    path: str = "alerts.jsonl"


@dataclass(frozen=True)
class AlertConsoleConfig:
    """alert.console.*"""

    enabled: bool = True


@dataclass(frozen=True)
class AlertConfig:
    """alert.*  (BT4 normalized alerting stage)"""

    enabled: bool = True
    # Snort convention: lower priority number = more severe.
    severity_map: dict[int, str] = field(
        default_factory=lambda: {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
    )
    default_severity: str = "MEDIUM"
    max_refs: int = 20
    filter: AlertFilterConfig = field(default_factory=AlertFilterConfig)
    aggregation: AlertAggregationConfig = field(
        default_factory=AlertAggregationConfig
    )
    storage: AlertStorageConfig = field(default_factory=AlertStorageConfig)
    console: AlertConsoleConfig = field(default_factory=AlertConsoleConfig)
    output_file: str | None = None


@dataclass(frozen=True)
class ReportConfig:
    """report.*  (BT4 report generator)"""

    top_n: int = 5
    time_bucket: str = "hour"  # hour | minute


@dataclass(frozen=True)
class Config:
    decoder: DecoderConfig = field(default_factory=DecoderConfig)
    preprocess: PreprocessConfig = field(default_factory=PreprocessConfig)
    flow: FlowConfig = field(default_factory=FlowConfig)
    engine: EngineConfig = field(default_factory=EngineConfig)
    alert: AlertConfig = field(default_factory=AlertConfig)
    report: ReportConfig = field(default_factory=ReportConfig)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_config(path: str | None = None, overrides: list[str] | None = None) -> Config:
    """Build a Config from defaults, an optional file and CLI overrides.

    ``overrides`` items look like ``"flow.tcp_idle_timeout=30"`` or
    ``"alert.filter.min_severity=HIGH"`` (nested sections are supported).
    Raises ConfigError on any unknown key or invalid value.
    """
    config = Config()
    if path:
        config = _apply(config, _read_file(path), "config")
    if overrides:
        config = _apply(config, _override_tree(overrides), "override")
    _validate(config)
    return config


def _override_tree(overrides: list[str]) -> dict[str, Any]:
    """Turn ``section.key=value`` items into a nested dict."""
    tree: dict[str, Any] = {}
    for item in overrides:
        key, sep, raw = item.partition("=")
        if not sep:
            raise ConfigError(f"override must look like section.key=value: {item!r}")
        parts = [part.strip() for part in key.strip().split(".") if part.strip()]
        if len(parts) < 2:
            raise ConfigError(f"override must look like section.key=value: {item!r}")
        node = tree
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            if not isinstance(child, dict):
                raise ConfigError(f"conflicting override path: {key!r}")
            node = child
        node[parts[-1]] = raw.strip()
    return tree


def _apply(current: Any, data: dict[str, Any], prefix: str) -> Any:
    """Recursively apply a nested dict to a (frozen) dataclass instance."""
    if not isinstance(data, dict):
        raise ConfigError(f"{prefix}: must be an object")
    known = {f.name for f in fields(current)}
    changes: dict[str, Any] = {}
    for name, value in data.items():
        if name not in known:
            raise ConfigError(f"unknown config key: {prefix}.{name}")
        default = getattr(current, name)
        if is_dataclass(default) and not isinstance(default, type):
            changes[name] = _apply(default, value, f"{prefix}.{name}")
        else:
            changes[name] = _coerce(f"{prefix}.{name}", value, default)
    return replace(current, **changes)


def _read_file(path: str) -> dict[str, dict[str, Any]]:
    file = Path(path)
    if not file.is_file():
        raise ConfigError(f"config file not found: {path}")
    text = file.read_text(encoding="utf-8")
    try:
        if file.suffix.lower() in (".yaml", ".yml"):
            try:
                import yaml  # optional dependency
            except ImportError as exc:
                raise ConfigError(
                    "YAML config needs PyYAML (pip install pyyaml); "
                    "or use a .json config"
                ) from exc
            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        if isinstance(exc, ConfigError):
            raise
        raise ConfigError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be an object")
    return data


# Tuple options whose items are integers (the others hold strings).
_INT_TUPLES = frozenset(
    {
        "engine.disabled_sids",
        "alert.filter.suppress_sids",
        "alert.filter.include_sids",
    }
)


def _coerce(key: str, value: Any, default: Any) -> Any:
    """Convert a value from JSON or the CLI (always str) to the default's type."""
    target = type(default)
    try:
        if target is bool:
            if isinstance(value, bool):
                return value
            if str(value).lower() in ("1", "true", "yes", "on"):
                return True
            if str(value).lower() in ("0", "false", "no", "off"):
                return False
            raise ValueError
        if target is int:
            if isinstance(value, bool) or float(value) != int(float(value)):
                raise ValueError
            return int(float(value))
        if target is float:
            if isinstance(value, bool):
                raise ValueError
            return float(value)
        if target is tuple:
            if isinstance(value, str):
                value = [v.strip() for v in value.split(",") if v.strip()]
            if not isinstance(value, (list, tuple)):
                raise ValueError
            convert = (
                int
                if any(key == name or key.endswith("." + name) for name in _INT_TUPLES)
                else str
            )
            return tuple(convert(v) for v in value)
        if target is dict:
            # e.g. alert.severity_map = {1: CRITICAL, 2: HIGH}; the CLI form
            # is "1=CRITICAL,2=HIGH".
            if isinstance(value, str):
                parsed: dict[int, str] = {}
                for item in value.split(","):
                    if not item.strip():
                        continue
                    left, sep, right = item.partition("=")
                    if not sep:
                        raise ValueError
                    parsed[int(left)] = right.strip().upper()
                return parsed
            if isinstance(value, dict):
                return {int(k): str(v).strip().upper() for k, v in value.items()}
            raise ValueError
        if default is None:
            if value is None or str(value).strip().lower() in ("", "none", "null"):
                return None
            return str(value)
        return str(value)
    except (TypeError, ValueError) as exc:
        name = "None" if default is None else target.__name__
        raise ConfigError(f"{key}: invalid {name} value {value!r}") from exc


def _validate(config: Config) -> None:
    pre, flow = config.preprocess, config.flow
    eng = config.engine
    if eng.max_payload_bytes <= 0:
        raise ConfigError("engine.max_payload_bytes must be > 0")
    if eng.max_content_backtrack <= 0:
        raise ConfigError("engine.max_content_backtrack must be > 0")
    if eng.default_priority < 0:
        raise ConfigError("engine.default_priority must be >= 0")
    for name in ("on_invalid", "on_unsupported"):
        if getattr(pre, name) not in POLICIES:
            raise ConfigError(f"preprocess.{name} must be one of {POLICIES}")
    if flow.portless not in PORTLESS_MODES:
        raise ConfigError(f"flow.portless must be one of {PORTLESS_MODES}")
    if config.decoder.max_body_bytes <= 0:
        raise ConfigError("decoder.max_body_bytes must be > 0")
    if flow.max_active_flows <= 0:
        raise ConfigError("flow.max_active_flows must be > 0")
    for name in ("tcp_idle_timeout", "udp_idle_timeout"):
        if getattr(flow, name) <= 0:
            raise ConfigError(f"flow.{name} must be > 0")
    for name in ("closed_linger", "sweep_interval"):
        if getattr(flow, name) < 0:
            raise ConfigError(f"flow.{name} must be >= 0")

    alert = config.alert
    if alert.default_severity.upper() not in SEVERITY_NAMES:
        raise ConfigError(
            f"alert.default_severity must be one of {SEVERITY_NAMES}"
        )
    for priority, name in alert.severity_map.items():
        if not isinstance(priority, int) or priority < 0:
            raise ConfigError("alert.severity_map keys must be >= 0 integers")
        if str(name).upper() not in SEVERITY_NAMES:
            raise ConfigError(
                f"alert.severity_map[{priority}] must be one of {SEVERITY_NAMES}"
            )
    if alert.filter.min_severity.upper() not in SEVERITY_NAMES:
        raise ConfigError(
            f"alert.filter.min_severity must be one of {SEVERITY_NAMES}"
        )
    for name in alert.filter.protocols:
        if str(name).upper() not in ("TCP", "UDP"):
            raise ConfigError("alert.filter.protocols may only contain TCP/UDP")
    for name in ("src_ips", "dst_ips"):
        for item in getattr(alert.filter, name):
            try:
                ipaddress.ip_network(str(item), strict=False)
            except ValueError as exc:
                raise ConfigError(
                    f"alert.filter.{name}: invalid IP/CIDR {item!r}"
                ) from exc
    if alert.max_refs <= 0:
        raise ConfigError("alert.max_refs must be > 0")
    if alert.storage.type not in STORAGE_TYPES:
        raise ConfigError(f"alert.storage.type must be one of {STORAGE_TYPES}")
    if not alert.storage.path:
        raise ConfigError("alert.storage.path must not be empty")
    agg = alert.aggregation
    if agg.window_seconds < 0:
        raise ConfigError("alert.aggregation.window_seconds must be >= 0")
    if agg.max_open_groups <= 0:
        raise ConfigError("alert.aggregation.max_open_groups must be > 0")
    if not agg.key_fields:
        raise ConfigError("alert.aggregation.key_fields must not be empty")
    for name in agg.key_fields:
        if name not in AGGREGATION_KEY_FIELDS:
            raise ConfigError(
                f"alert.aggregation.key_fields: unknown field {name!r} "
                f"(allowed: {AGGREGATION_KEY_FIELDS})"
            )
    if config.report.top_n <= 0:
        raise ConfigError("report.top_n must be > 0")
    if config.report.time_bucket not in TIME_BUCKETS:
        raise ConfigError(f"report.time_bucket must be one of {TIME_BUCKETS}")
