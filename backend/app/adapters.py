from typing import Any, Literal

from pydantic import ValidationError

from app.schemas import AlertCreate, Severity

AdapterName = Literal["wazuh", "suricata", "elasticsearch"]


class AdapterPayloadError(ValueError):
    pass


def _nested(event: dict[str, Any], *path: str) -> Any:
    value: Any = event
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _first(event: dict[str, Any], *paths: tuple[str, ...]) -> Any:
    for path in paths:
        value = _nested(event, *path)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text or None
    return None


def _required_text(value: Any, field: str) -> str:
    text = _text(value)
    if text is None:
        raise AdapterPayloadError(f"Missing or invalid required field: {field}")
    return text


def _numeric_severity(value: Any, source: str) -> Severity:
    if isinstance(value, bool) or (
        isinstance(value, float) and not value.is_integer()
    ):
        raise AdapterPayloadError(f"{source} severity must be an integer")
    try:
        level = int(value)
    except (TypeError, ValueError):
        raise AdapterPayloadError(f"{source} event is missing a numeric severity") from None

    if source == "wazuh":
        if level < 0:
            raise AdapterPayloadError("Wazuh rule.level must not be negative")
        if level <= 3:
            return Severity.LOW
        if level <= 7:
            return Severity.MEDIUM
        if level <= 11:
            return Severity.HIGH
        return Severity.CRITICAL
    if source == "suricata":
        try:
            return {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}[level]
        except KeyError:
            raise AdapterPayloadError(
                "Suricata alert.severity must be 1, 2, or 3"
            ) from None

    if not 0 <= level <= 100:
        raise AdapterPayloadError("ECS event.severity must be between 0 and 100")
    if level < 25:
        return Severity.LOW
    if level < 50:
        return Severity.MEDIUM
    if level < 75:
        return Severity.HIGH
    return Severity.CRITICAL


def _severity(value: Any, source: str) -> Severity:
    if source == "elasticsearch" and isinstance(value, str):
        try:
            return Severity(value.casefold())
        except ValueError:
            pass
    return _numeric_severity(value, source)


def normalize_event(source: AdapterName, event: dict[str, Any]) -> AlertCreate:
    if source == "wazuh":
        rule = event.get("rule") if isinstance(event.get("rule"), dict) else {}
        agent = event.get("agent") if isinstance(event.get("agent"), dict) else {}
        values = {
            "timestamp": event.get("timestamp"),
            "source": "wazuh",
            "host": _first(event, ("agent", "name"), ("host", "name")),
            "user": _first(
                event,
                ("data", "srcuser"),
                ("data", "dstuser"),
                ("user", "name"),
            ),
            "src_ip": _first(event, ("data", "srcip"), ("source", "ip")),
            "dst_ip": _first(event, ("data", "dstip"), ("destination", "ip")),
            "rule_id": _required_text(rule.get("id"), "rule.id"),
            "rule_name": _required_text(rule.get("description"), "rule.description"),
            "raw_event": event,
            "severity": _numeric_severity(rule.get("level"), "wazuh"),
        }
        if not values["host"]:
            values["host"] = agent.get("id")
    elif source == "suricata":
        alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
        values = {
            "timestamp": event.get("timestamp"),
            "source": "suricata",
            "host": _first(event, ("host", "name")),
            "user": _first(event, ("user", "name")),
            "src_ip": event.get("src_ip"),
            "dst_ip": event.get("dest_ip"),
            "rule_id": _required_text(alert.get("signature_id"), "alert.signature_id"),
            "rule_name": _required_text(alert.get("signature"), "alert.signature"),
            "raw_event": event,
            "severity": _numeric_severity(alert.get("severity"), "suricata"),
        }
    else:
        source_event = (
            event.get("_source")
            if isinstance(event.get("_source"), dict)
            else event
        )
        values = {
            "timestamp": _first(source_event, ("@timestamp",), ("timestamp",)),
            "source": "elasticsearch",
            "host": _first(source_event, ("host", "name")),
            "user": _first(source_event, ("user", "name")),
            "src_ip": _first(source_event, ("source", "ip")),
            "dst_ip": _first(source_event, ("destination", "ip")),
            "rule_id": _first(source_event, ("rule", "id"), ("event", "code")),
            "rule_name": _first(
                source_event,
                ("rule", "name"),
                ("message",),
                ("event", "action"),
            ),
            "raw_event": event,
            "severity": _severity(
                _first(source_event, ("event", "severity")),
                "elasticsearch",
            ),
        }
        values["rule_id"] = _required_text(values["rule_id"], "rule.id or event.code")
        values["rule_name"] = _required_text(
            values["rule_name"],
            "rule.name, message, or event.action",
        )

    try:
        return AlertCreate.model_validate(values)
    except ValidationError as error:
        raise AdapterPayloadError(str(error)) from error
