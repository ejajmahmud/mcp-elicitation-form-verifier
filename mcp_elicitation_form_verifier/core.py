"""Core validator and session state machine for MCP elicitation/create requests."""
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse


ALLOWED_MODES: Set[str] = {"form", "url"}
ALLOWED_PRIMITIVE_TYPES: Set[str] = {"string", "number", "integer", "boolean"}
ALLOWED_STRING_FORMATS: Set[str] = {"email", "uri", "date", "date-time"}
ALLOWED_ACTIONS: Set[str] = {"accept", "decline", "cancel"}
REDIRECT_PARAM_KEYS: Set[str] = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return_to",
    "return_url",
    "next",
    "continue",
    "callback",
    "dest",
    "target",
}
METADATA_HOSTS: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "169.254.169.254",
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ElicitationError(ValueError):
    """Raised when an elicitation operation or state transition is invalid."""


@dataclass(frozen=True)
class UrlSafetyPolicy:
    """Security policy for MCP URL-mode elicitation targets."""

    require_https: bool = True
    block_private_ips: bool = True
    block_userinfo: bool = True
    check_redirect_params: bool = True
    allowed_hosts: Tuple[str, ...] = ()
    blocked_hosts: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ElicitationFinding:
    """Single validation finding for an elicitation request or submission."""

    code: str
    severity: str
    field: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "message": self.message,
        }


@dataclass
class ElicitationRequestReport:
    """Structured audit report for an MCP elicitation/create payload."""

    mode: str
    valid: bool
    findings: List[ElicitationFinding] = field(default_factory=list)
    property_names: List[str] = field(default_factory=list)
    normalized_url: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "valid": self.valid,
            "findings": [f.to_dict() for f in self.findings],
            "property_names": self.property_names,
            "normalized_url": self.normalized_url,
        }


@dataclass
class ElicitationSession:
    """Tracked pending elicitation lifecycle state."""

    elicitation_id: str
    mode: str
    request: Dict[str, Any]
    created_at_ms: int
    ttl_ms: int
    state: str = "pending"
    resolved_at_ms: Optional[int] = None
    content: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class ElicitationResolution:
    """Result of resolving a pending elicitation session."""

    elicitation_id: str
    action: str
    state: str
    content: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "elicitation_id": self.elicitation_id,
            "action": self.action,
            "state": self.state,
            "content": self.content,
        }


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return _is_bool(value)
    if expected_type == "integer":
        return _is_int(value)
    if expected_type == "number":
        return _is_number(value)
    return False


def _validate_string_format(value: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(EMAIL_RE.match(value))
    if fmt == "uri":
        parsed = urlparse(value)
        return bool(parsed.scheme and parsed.netloc)
    if fmt == "date":
        if not DATE_RE.match(value):
            return False
        try:
            datetime.strptime(value, "%Y-%m-%d")
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            datetime.fromisoformat(candidate)
            return True
        except ValueError:
            return False
    return True


def _is_unsafe_ip(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def verify_url_target(
    url: str,
    policy: Optional[UrlSafetyPolicy] = None,
) -> List[ElicitationFinding]:
    """Validate an external URL-mode elicitation target against SSRF and open-redirect rules."""
    pol = policy or UrlSafetyPolicy()
    findings: List[ElicitationFinding] = []
    if not isinstance(url, str) or not url.strip():
        findings.append(ElicitationFinding("EMPTY_URL", "error", "url", "URL-mode elicitation requires a non-empty url."))
        return findings

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if pol.require_https and scheme != "https":
        findings.append(
            ElicitationFinding("INSECURE_URL_SCHEME", "error", "url", f"URL scheme '{scheme}' is not https.")
        )
    elif scheme not in ("http", "https"):
        findings.append(
            ElicitationFinding("UNSUPPORTED_URL_SCHEME", "error", "url", f"URL scheme '{scheme}' is forbidden.")
        )

    if not parsed.netloc or not parsed.hostname:
        findings.append(ElicitationFinding("MISSING_URL_HOST", "error", "url", "URL must include a valid host."))
        return findings

    if pol.block_userinfo and (parsed.username is not None or parsed.password is not None):
        findings.append(
            ElicitationFinding("URL_USERINFO_FORBIDDEN", "error", "url", "URL must not embed userinfo credentials.")
        )

    host = parsed.hostname.lower().rstrip(".")
    if pol.block_private_ips and (host in METADATA_HOSTS or host.endswith(".local") or _is_unsafe_ip(host)):
        findings.append(
            ElicitationFinding("UNSAFE_URL_HOST", "error", "url", f"Host '{host}' is private, loopback, or metadata.")
        )

    if pol.blocked_hosts and any(host == b.lower() or host.endswith("." + b.lower()) for b in pol.blocked_hosts):
        findings.append(
            ElicitationFinding("BLOCKED_URL_HOST", "error", "url", f"Host '{host}' matches blocked host policy.")
        )

    if pol.allowed_hosts and not any(host == a.lower() or host.endswith("." + a.lower()) for a in pol.allowed_hosts):
        findings.append(
            ElicitationFinding("HOST_NOT_ALLOWLISTED", "error", "url", f"Host '{host}' is outside allowed_hosts.")
        )

    if pol.check_redirect_params and parsed.query:
        query = parse_qs(parsed.query, keep_blank_values=True)
        for key, vals in query.items():
            if key.lower() in REDIRECT_PARAM_KEYS:
                for val in vals:
                    sub = urlparse(val.strip())
                    if val.strip().startswith("//"):
                        findings.append(
                            ElicitationFinding(
                                "OPEN_REDIRECT_PARAM",
                                "error",
                                f"url?{key}",
                                f"Protocol-relative redirect parameter '{key}' is unsafe.",
                            )
                        )
                    elif sub.scheme and sub.scheme.lower() not in ("https",):
                        findings.append(
                            ElicitationFinding(
                                "UNSAFE_REDIRECT_SCHEME",
                                "error",
                                f"url?{key}",
                                f"Redirect parameter '{key}' uses non-HTTPS scheme '{sub.scheme}'.",
                            )
                        )
                    elif sub.hostname:
                        sub_host = sub.hostname.lower().rstrip(".")
                        if _is_unsafe_ip(sub_host) or sub_host in METADATA_HOSTS:
                            findings.append(
                                ElicitationFinding(
                                    "UNSAFE_REDIRECT_HOST",
                                    "error",
                                    f"url?{key}",
                                    f"Redirect parameter '{key}' targets unsafe host '{sub_host}'.",
                                )
                            )
                        elif sub_host != host and (
                            not pol.allowed_hosts
                            or not any(sub_host == a.lower() or sub_host.endswith("." + a.lower()) for a in pol.allowed_hosts)
                        ):
                            findings.append(
                                ElicitationFinding(
                                    "CROSS_HOST_REDIRECT_PARAM",
                                    "warning",
                                    f"url?{key}",
                                    f"Redirect parameter '{key}' targets external host '{sub_host}'.",
                                )
                            )

    return findings


def _validate_property_schema(name: str, prop: Any) -> List[ElicitationFinding]:
    findings: List[ElicitationFinding] = []
    field_path = f"requestedSchema.properties.{name}"
    if not isinstance(prop, dict):
        findings.append(ElicitationFinding("INVALID_PROPERTY_SCHEMA", "error", field_path, "Property schema must be a dict."))
        return findings

    ptype = prop.get("type")
    if ptype == "array":
        items = prop.get("items")
        if not isinstance(items, dict) or (not isinstance(items.get("enum"), list) and not isinstance(items.get("anyOf"), list)):
            findings.append(
                ElicitationFinding(
                    "UNSUPPORTED_NESTED_ARRAY",
                    "error",
                    field_path,
                    "Array properties are only permitted for enum multi-select schemas.",
                )
            )
            return findings
        if "default" in prop and not isinstance(prop["default"], list):
            findings.append(ElicitationFinding("DEFAULT_TYPE_MISMATCH", "error", field_path, "Array default must be a list."))
        return findings

    if ptype not in ALLOWED_PRIMITIVE_TYPES:
        findings.append(
            ElicitationFinding(
                "DISALLOWED_PROPERTY_TYPE",
                "error",
                field_path,
                f"Property type '{ptype}' is not an allowed flat primitive ({sorted(ALLOWED_PRIMITIVE_TYPES)}).",
            )
        )
        return findings

    if "enum" in prop:
        enum_vals = prop["enum"]
        if not isinstance(enum_vals, list) or not enum_vals:
            findings.append(ElicitationFinding("INVALID_ENUM", "error", field_path, "enum must be a non-empty list."))
        else:
            for item in enum_vals:
                if not _matches_type(item, ptype):
                    findings.append(
                        ElicitationFinding(
                            "ENUM_TYPE_MISMATCH",
                            "error",
                            field_path,
                            f"Enum value {item!r} does not match type '{ptype}'.",
                        )
                    )
                    break
            if "enumNames" in prop:
                names = prop["enumNames"]
                if not isinstance(names, list) or len(names) != len(enum_vals):
                    findings.append(
                        ElicitationFinding(
                            "ENUM_NAMES_LENGTH_MISMATCH",
                            "error",
                            field_path,
                            "enumNames length must match enum length.",
                        )
                    )

    if ptype == "string":
        fmt = prop.get("format")
        if fmt is not None and fmt not in ALLOWED_STRING_FORMATS:
            findings.append(
                ElicitationFinding(
                    "UNSUPPORTED_STRING_FORMAT",
                    "error",
                    field_path,
                    f"String format '{fmt}' is not in {sorted(ALLOWED_STRING_FORMATS)}.",
                )
            )
        min_len = prop.get("minLength")
        max_len = prop.get("maxLength")
        if min_len is not None and max_len is not None and min_len > max_len:
            findings.append(ElicitationFinding("INVALID_STRING_BOUNDS", "error", field_path, "minLength > maxLength."))

    if ptype in ("integer", "number"):
        minimum = prop.get("minimum")
        maximum = prop.get("maximum")
        if minimum is not None and maximum is not None and minimum > maximum:
            findings.append(ElicitationFinding("INVALID_NUMERIC_BOUNDS", "error", field_path, "minimum > maximum."))

    if "default" in prop:
        default_val = prop["default"]
        if not _matches_type(default_val, ptype):
            findings.append(
                ElicitationFinding(
                    "DEFAULT_TYPE_MISMATCH",
                    "error",
                    field_path,
                    f"Default {default_val!r} does not match type '{ptype}'.",
                )
            )
        elif "enum" in prop and isinstance(prop["enum"], list) and default_val not in prop["enum"]:
            findings.append(
                ElicitationFinding(
                    "DEFAULT_NOT_IN_ENUM",
                    "error",
                    field_path,
                    f"Default {default_val!r} is not present in enum.",
                )
            )
        elif ptype == "string" and prop.get("format") in ALLOWED_STRING_FORMATS and not _validate_string_format(default_val, prop["format"]):
            findings.append(
                ElicitationFinding(
                    "DEFAULT_FORMAT_INVALID",
                    "error",
                    field_path,
                    f"Default {default_val!r} fails format '{prop['format']}'.",
                )
            )

    return findings


def verify_elicitation_request(
    request: Dict[str, Any],
    url_policy: Optional[UrlSafetyPolicy] = None,
) -> ElicitationRequestReport:
    """Validate an MCP elicitation/create payload in form or url mode."""
    if not isinstance(request, dict):
        raise ElicitationError("Elicitation request must be a dictionary.")

    findings: List[ElicitationFinding] = []
    mode = request.get("mode", "form")
    if mode not in ALLOWED_MODES:
        findings.append(
            ElicitationFinding("INVALID_MODE", "error", "mode", f"Mode '{mode}' must be 'form' or 'url'.")
        )
        return ElicitationRequestReport(mode=str(mode), valid=False, findings=findings)

    message = request.get("message")
    if not isinstance(message, str) or not message.strip():
        findings.append(ElicitationFinding("MISSING_MESSAGE", "error", "message", "message must be a non-empty string."))

    if mode == "url":
        elicit_id = request.get("elicitationId")
        if not isinstance(elicit_id, str) or not elicit_id.strip():
            findings.append(
                ElicitationFinding(
                    "MISSING_ELICITATION_ID",
                    "error",
                    "elicitationId",
                    "URL-mode elicitation requires a non-empty elicitationId.",
                )
            )
        raw_url = request.get("url", "")
        findings.extend(verify_url_target(raw_url, policy=url_policy))
        has_error = any(f.severity == "error" for f in findings)
        return ElicitationRequestReport(
            mode="url",
            valid=not has_error,
            findings=findings,
            normalized_url=raw_url.strip() if isinstance(raw_url, str) else None,
        )

    schema = request.get("requestedSchema")
    if not isinstance(schema, dict):
        findings.append(
            ElicitationFinding("MISSING_SCHEMA", "error", "requestedSchema", "Form mode requires requestedSchema object.")
        )
        return ElicitationRequestReport(mode="form", valid=False, findings=findings)

    if schema.get("type") != "object":
        findings.append(
            ElicitationFinding(
                "INVALID_ROOT_SCHEMA_TYPE",
                "error",
                "requestedSchema.type",
                "requestedSchema.type must be 'object'.",
            )
        )

    props = schema.get("properties")
    prop_names: List[str] = []
    if not isinstance(props, dict) or not props:
        findings.append(
            ElicitationFinding(
                "EMPTY_PROPERTIES",
                "error",
                "requestedSchema.properties",
                "requestedSchema.properties must be a non-empty object.",
            )
        )
    else:
        for prop_name, prop_schema in props.items():
            prop_names.append(prop_name)
            findings.extend(_validate_property_schema(prop_name, prop_schema))

    required = schema.get("required", [])
    if not isinstance(required, list):
        findings.append(
            ElicitationFinding("INVALID_REQUIRED", "error", "requestedSchema.required", "required must be a list.")
        )
    elif isinstance(props, dict):
        for req_key in required:
            if req_key not in props:
                findings.append(
                    ElicitationFinding(
                        "UNKNOWN_REQUIRED_FIELD",
                        "error",
                        "requestedSchema.required",
                        f"Required field '{req_key}' is missing from properties.",
                    )
                )

    has_error = any(f.severity == "error" for f in findings)
    return ElicitationRequestReport(
        mode="form",
        valid=not has_error,
        findings=findings,
        property_names=prop_names,
    )


def _validate_submission_content(
    schema: Dict[str, Any],
    content: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    if not isinstance(content, dict):
        raise ElicitationError("Accept action requires a dictionary content payload.")

    props = schema.get("properties", {})
    required = schema.get("required", [])
    normalized: Dict[str, Any] = {}

    for req in required:
        if req not in content or content[req] is None:
            raise ElicitationError(f"Missing required elicitation field '{req}'.")

    for key, val in content.items():
        if key not in props:
            raise ElicitationError(f"Unexpected elicitation field '{key}' not in requestedSchema.")
        spec = props[key]
        ptype = spec.get("type")
        if ptype == "array":
            if not isinstance(val, list):
                raise ElicitationError(f"Field '{key}' must be a list.")
            items = spec.get("items", {})
            allowed_vals = items.get("enum")
            if isinstance(allowed_vals, list):
                for item in val:
                    if item not in allowed_vals:
                        raise ElicitationError(f"Field '{key}' contains invalid enum item {item!r}.")
            normalized[key] = list(val)
            continue

        if not _matches_type(val, ptype):
            raise ElicitationError(f"Field '{key}' expected type '{ptype}', got {type(val).__name__}.")
        if "enum" in spec and val not in spec["enum"]:
            raise ElicitationError(f"Field '{key}' value {val!r} is not in enum {spec['enum']!r}.")
        if ptype == "string":
            if "minLength" in spec and len(val) < spec["minLength"]:
                raise ElicitationError(f"Field '{key}' shorter than minLength {spec['minLength']}.")
            if "maxLength" in spec and len(val) > spec["maxLength"]:
                raise ElicitationError(f"Field '{key}' exceeds maxLength {spec['maxLength']}.")
            fmt = spec.get("format")
            if fmt and not _validate_string_format(val, fmt):
                raise ElicitationError(f"Field '{key}' does not match format '{fmt}'.")
        if ptype in ("integer", "number"):
            if "minimum" in spec and val < spec["minimum"]:
                raise ElicitationError(f"Field '{key}' below minimum {spec['minimum']}.")
            if "maximum" in spec and val > spec["maximum"]:
                raise ElicitationError(f"Field '{key}' exceeds maximum {spec['maximum']}.")
        normalized[key] = val

    for key, spec in props.items():
        if key not in normalized and "default" in spec:
            normalized[key] = spec["default"]

    return normalized


class ElicitationSessionStore:
    """In-memory pending elicitation FSM enforcing TTL and single-resolution semantics."""

    def __init__(self, url_policy: Optional[UrlSafetyPolicy] = None, default_ttl_ms: int = 300_000) -> None:
        self._url_policy = url_policy or UrlSafetyPolicy()
        self._default_ttl_ms = default_ttl_ms
        self._sessions: Dict[str, ElicitationSession] = {}

    def register(
        self,
        elicitation_id: str,
        request: Dict[str, Any],
        now_ms: int,
        ttl_ms: Optional[int] = None,
    ) -> ElicitationSession:
        if not elicitation_id:
            raise ElicitationError("elicitation_id must be non-empty.")
        if elicitation_id in self._sessions:
            raise ElicitationError(f"Duplicate elicitation_id '{elicitation_id}'.")
        report = verify_elicitation_request(request, url_policy=self._url_policy)
        if not report.valid:
            msgs = "; ".join(f.message for f in report.findings if f.severity == "error")
            raise ElicitationError(f"Invalid elicitation request: {msgs}")
        session = ElicitationSession(
            elicitation_id=elicitation_id,
            mode=report.mode,
            request=dict(request),
            created_at_ms=now_ms,
            ttl_ms=ttl_ms if ttl_ms is not None else self._default_ttl_ms,
        )
        self._sessions[elicitation_id] = session
        return session

    def get(self, elicitation_id: str, now_ms: Optional[int] = None) -> ElicitationSession:
        session = self._sessions.get(elicitation_id)
        if session is None:
            raise ElicitationError(f"Unknown elicitation_id '{elicitation_id}'.")
        if now_ms is not None and session.state == "pending":
            if now_ms - session.created_at_ms > session.ttl_ms:
                session.state = "expired"
                session.resolved_at_ms = now_ms
        return session

    def resolve(
        self,
        elicitation_id: str,
        action: str,
        now_ms: int,
        content: Optional[Dict[str, Any]] = None,
    ) -> ElicitationResolution:
        if action not in ALLOWED_ACTIONS:
            raise ElicitationError(f"Invalid elicitation action '{action}'.")
        session = self.get(elicitation_id, now_ms=now_ms)
        if session.state != "pending":
            raise ElicitationError(
                f"Cannot resolve elicitation '{elicitation_id}' in state '{session.state}'."
            )

        normalized_content: Optional[Dict[str, Any]] = None
        if action == "accept":
            if session.mode == "form":
                normalized_content = _validate_submission_content(
                    session.request["requestedSchema"], content
                )
            else:
                normalized_content = dict(content) if isinstance(content, dict) else {}
            session.state = "accepted"
        elif action == "decline":
            session.state = "declined"
        else:
            session.state = "cancelled"

        session.resolved_at_ms = now_ms
        session.content = normalized_content
        return ElicitationResolution(
            elicitation_id=elicitation_id,
            action=action,
            state=session.state,
            content=normalized_content,
        )

    def pending_ids(self, now_ms: Optional[int] = None) -> List[str]:
        result: List[str] = []
        for eid in list(self._sessions.keys()):
            sess = self.get(eid, now_ms=now_ms)
            if sess.state == "pending":
                result.append(eid)
        return result
