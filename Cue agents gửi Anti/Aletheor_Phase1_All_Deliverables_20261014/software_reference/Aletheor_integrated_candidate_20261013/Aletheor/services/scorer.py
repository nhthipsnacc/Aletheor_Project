from __future__ import annotations

from datetime import datetime, timezone
import math
from typing import Any

WEIGHTS = {
    "domain_age": 0.18,
    "infrastructure": 0.20,
    "code_behavior": 0.20,
    "social_engineering": 0.27,
    "community_trust": 0.15,
}
REQUIRED_AXES = tuple(WEIGHTS)

# Signal names in service evidence and UI axes are both accepted. In particular,
# infrastructure -> tls and code_behavior -> content are aliases, not separate checks.
SIGNAL_TO_AXIS = {
    "domain_age": "domain_age",
    "tls": "infrastructure",
    "content": "code_behavior",
    "social_engineering": "social_engineering",
    "community_trust": "community_trust",
}
_SIGNAL_KEY_ALIASES = {
    "domain_age": "domain_age", "age": "domain_age",
    "tls": "tls", "infrastructure": "tls",
    "content": "content", "code_behavior": "content",
    "social_engineering": "social_engineering",
    "community_trust": "community_trust",
}
REQUIRED_SIGNALS = tuple(SIGNAL_TO_AXIS)
SIGNAL_STATUSES = {"OBSERVED_RISK", "CHECKED_CLEAR", "UNKNOWN", "NOT_APPLICABLE"}
CONFIDENCE_LEVELS = {"low": 1, "medium": 2, "high": 3}
SAFE_MIN_SCORE = 75
SAFE_MIN_CONFIDENCE = "high"

# N/A is a server policy decision, not an input-controlled escape hatch. A QR URL
# remains URL-applicable; only non-URL QR payloads may use the QR N/A policy.
_NOT_APPLICABLE_BY_KIND = {
    "text": {"domain_age", "tls", "community_trust"},
    "audio": {"domain_age", "tls", "community_trust"},
}


def make_flag(severity: str, title: str, detail: str, category: str) -> dict[str, str]:
    return {"severity": severity, "title": title, "detail": detail, "category": category}


def _allowed_not_applicable(kind: str, evidence: dict[str, Any]) -> set[str]:
    if kind in _NOT_APPLICABLE_BY_KIND:
        return set(_NOT_APPLICABLE_BY_KIND[kind])
    if kind == "qr":
        qr = evidence.get("qr") or {}
        if isinstance(qr, dict) and qr.get("payload_type") != "url":
            return {"domain_age", "tls", "community_trust"}
    return set()


def _raw_status(value: Any) -> str | None:
    status = value.get("status") if isinstance(value, dict) else value
    return status.upper() if isinstance(status, str) else None


def _canonical_signals(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    output: dict[str, Any] = {}
    for raw_key, raw_value in value.items():
        if not isinstance(raw_key, str):
            continue
        signal = _SIGNAL_KEY_ALIASES.get(raw_key.strip().lower())
        if signal is None:
            continue
        previous = output.get(signal)
        # Conflicting aliases fail closed: any observed risk wins over clear/unknown.
        if previous is None or _raw_status(raw_value) == "OBSERVED_RISK" or _raw_status(previous) != "OBSERVED_RISK":
            output[signal] = raw_value
    return output


def _legacy_errors(evidence: dict[str, Any]) -> dict[str, str]:
    coverage = evidence.get("coverage")
    if not isinstance(coverage, dict):
        return {signal: "malformed_coverage" for signal in REQUIRED_SIGNALS}
    errors = coverage.get("errors", {})
    if not isinstance(errors, dict):
        return {signal: "malformed_coverage_errors" for signal in REQUIRED_SIGNALS}
    normalized: dict[str, str] = {}
    for raw_name, reason in errors.items():
        if not isinstance(raw_name, str):
            continue
        signal = _SIGNAL_KEY_ALIASES.get(raw_name.strip().lower())
        if signal:
            normalized[signal] = str(reason or "evidence_error")[:120]
    return normalized


def _valid_metric(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(float(value)) or not 0 <= float(value) <= 100:
        return None
    return int(round(float(value)))


def _metric_for_signal(metrics: Any, signal: str, axis: str) -> int | None:
    if not isinstance(metrics, dict):
        return None
    value = metrics.get(axis)
    if value is None and signal != axis:
        value = metrics.get(signal)
    return _valid_metric(value)


def _normalise_signals(kind: str, metrics: dict[str, Any], evidence: dict[str, Any]):
    supplied = _canonical_signals(evidence.get("signals"))
    errors = _legacy_errors(evidence)
    allowed_na = _allowed_not_applicable(kind, evidence)
    normalized: dict[str, dict[str, Any]] = {}
    axis_metrics: dict[str, int | None] = {axis: None for axis in REQUIRED_AXES}
    invalid: dict[str, str] = {}
    unscored: dict[str, str] = {}

    for signal, axis in SIGNAL_TO_AXIS.items():
        raw_value = supplied.get(signal)
        raw = raw_value if isinstance(raw_value, dict) else {}
        status = _raw_status(raw_value) or "UNKNOWN"
        reason = str(raw.get("reason") or "")[:240]
        source = str(raw.get("source") or "")[:120]
        confidence = str(raw.get("confidence") or "unknown").lower()
        metric = _metric_for_signal(metrics, signal, axis)
        error = errors.get(signal)

        if status not in SIGNAL_STATUSES:
            status, error = "UNKNOWN", "invalid_status"

        if status == "NOT_APPLICABLE":
            if signal not in allowed_na or not reason or not source:
                status, error = "UNKNOWN", "invalid_not_applicable"
            else:
                metric = None
                confidence = "not_applicable"
        elif status == "OBSERVED_RISK":
            # Never erase a directly observed risk just because its supporting metric,
            # provenance, or another evidence check is missing. Preserve the risk flag;
            # separately mark the signal unscored so it cannot complete coverage.
            problems = []
            if error:
                problems.append(error)
            if not source:
                problems.append("missing_provenance")
            if not reason:
                reason = f"Risk status observed for {signal}; detailed explanation was not supplied."
                problems.append("missing_reason")
            if metric is None:
                problems.append("missing_or_invalid_metric")
            if confidence not in CONFIDENCE_LEVELS:
                confidence = "unknown"
                problems.append("missing_or_invalid_confidence")
            if problems:
                issue = ";".join(dict.fromkeys(problems))
                invalid[signal] = issue
                unscored[signal] = issue
                metric = None
            else:
                axis_metrics[axis] = metric
        elif status == "CHECKED_CLEAR":
            problem = error
            if not problem and (not source or not reason):
                problem = "missing_provenance"
            if not problem and metric is None:
                problem = "missing_or_invalid_metric"
            if not problem and confidence not in CONFIDENCE_LEVELS:
                problem = "missing_or_invalid_confidence"
            if problem:
                status, error = "UNKNOWN", problem
                invalid[signal] = problem
                metric = None
                confidence = "unknown"
            else:
                axis_metrics[axis] = metric
        else:
            # UNKNOWN signals carry no numeric value, even if a caller supplied one.
            status = "UNKNOWN"
            metric = None
            confidence = "unknown"
            if error:
                invalid[signal] = error

        if status == "UNKNOWN":
            axis_metrics[axis] = None
            confidence = "unknown"
            if error:
                invalid[signal] = error
        normalized[signal] = {
            "status": status,
            "source": source or None,
            "reason": reason or None,
            "confidence": confidence,
        }

    return normalized, axis_metrics, invalid, errors, unscored


def _make_risk_flags(signals: dict[str, dict[str, Any]], flags: list[dict[str, str]]) -> list[dict[str, str]]:
    output = [dict(flag) for flag in flags if isinstance(flag, dict)]
    existing = {str(flag.get("category", "")) for flag in output}
    labels = {
        "domain_age": ("Tuổi tên miền có dấu hiệu rủi ro", "domain_age"),
        "tls": ("Phát hiện rủi ro TLS/vận chuyển", "transport_security"),
        "content": ("Nội dung có dấu hiệu rủi ro", "content"),
        "social_engineering": ("Phát hiện dấu hiệu thao túng xã hội", "social_engineering"),
        "community_trust": ("Tín nhiệm cộng đồng có dấu hiệu rủi ro", "community_trust"),
    }
    for signal, item in signals.items():
        if item["status"] == "OBSERVED_RISK":
            title, category = labels[signal]
            if category not in existing:
                output.append(make_flag(
                    "medium", title,
                    item.get("reason") or "Bằng chứng có dấu hiệu rủi ro; cần xác minh độc lập.",
                    category,
                ))
                existing.add(category)
    return output


def score_result(kind: str, metrics: dict[str, Any] | None, flags: list[dict[str, str]] | None,
                 evidence: dict[str, Any] | None = None, summary: str | None = None) -> dict[str, Any]:
    """Fail closed on incomplete evidence; preserve all observed risks and never score UNKNOWN."""
    output_evidence = dict(evidence or {})
    normalized, radar_metrics, invalid, legacy_errors, unscored_map = _normalise_signals(
        kind, metrics or {}, output_evidence
    )
    output_flags = _make_risk_flags(normalized, list(flags or []))

    unknown = [signal for signal, item in normalized.items() if item["status"] == "UNKNOWN"]
    not_applicable = [signal for signal, item in normalized.items()
                      if item["status"] == "NOT_APPLICABLE"]
    measured = [signal for signal, item in normalized.items()
                if item["status"] in {"OBSERVED_RISK", "CHECKED_CLEAR"}
                and radar_metrics[SIGNAL_TO_AXIS[signal]] is not None]
    unscored = [signal for signal in REQUIRED_SIGNALS if signal in unscored_map]
    active_errors = {signal: reason for signal, reason in legacy_errors.items()
                     if normalized[signal]["status"] != "NOT_APPLICABLE"}
    complete = (not unknown and not unscored
                and len(measured) + len(not_applicable) == len(REQUIRED_SIGNALS)
                and not active_errors)

    measured_confidence = [normalized[signal]["confidence"] for signal in measured]
    confidence_level = (
        min(measured_confidence, key=lambda level: CONFIDENCE_LEVELS.get(level, 0))
        if measured_confidence else "unknown"
    )
    signal_confidence_high = bool(measured) and all(
        normalized[signal]["confidence"] == SAFE_MIN_CONFIDENCE for signal in measured
    )
    has_checked_clear_evidence = any(
        normalized[signal]["status"] == "CHECKED_CLEAR" for signal in measured
    )
    scoring_sufficient = complete and bool(measured) and signal_confidence_high
    confidence_sufficient = scoring_sufficient and has_checked_clear_evidence

    weighted = [(radar_metrics[axis], weight) for axis, weight in WEIGHTS.items()
                if radar_metrics[axis] is not None]
    computed_score: int | None = None
    if weighted:
        weight_total = sum(weight for _, weight in weighted)
        base_score = sum(value * weight for value, weight in weighted) / weight_total
        deductions = {"critical": 32, "high": 18, "medium": 9, "low": 3}
        penalty = min(75, sum(deductions.get(flag.get("severity", "low"), 3)
                              for flag in output_flags))
        computed_score = max(0, min(100, round(base_score - penalty)))

    # Do not surface a numeric overall score that could visually imply safety when
    # mandatory evidence or confidence is incomplete. Per-axis unknown metrics remain null.
    trust_score = computed_score if scoring_sufficient else None
    has_risk = bool(output_flags) or any(
        item["status"] == "OBSERVED_RISK" for item in normalized.values()
    )
    if not scoring_sufficient or trust_score is None:
        verdict = "INSUFFICIENT_DATA"
    elif has_risk:
        verdict = "DANGER" if trust_score < 40 else "SUSPICIOUS"
    elif not has_checked_clear_evidence:
        verdict = "INSUFFICIENT_DATA"
    elif trust_score >= SAFE_MIN_SCORE:
        verdict = "SAFE"
    elif trust_score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "DANGER"
    # Public response invariant: the UI must never receive SAFE with a null score.
    if verdict == "SAFE" and trust_score is None:
        verdict = "INSUFFICIENT_DATA"

    coverage_errors = {signal: reason for signal, reason in active_errors.items()}
    coverage_errors.update(invalid)
    missing = [signal for signal in REQUIRED_SIGNALS if signal in set(unknown) | set(unscored)]
    measured_axes = [axis for axis in REQUIRED_AXES if radar_metrics[axis] is not None]
    output_evidence["signals"] = normalized
    output_evidence["coverage"] = {
        "required_axes": list(REQUIRED_AXES),
        "required_signals": list(REQUIRED_SIGNALS),
        "measured_axes": measured_axes,
        "measured_signals": measured,
        "unknown_signals": unknown,
        "unscored_signals": unscored,
        "missing_axes": list(dict.fromkeys(SIGNAL_TO_AXIS[signal] for signal in missing)),
        "not_applicable_signals": not_applicable,
        "errors": coverage_errors,
        "invalid_signals": invalid,
        "complete": complete,
    }
    output_evidence["confidence"] = {
        "level": confidence_level,
        "sufficient_for_safe": confidence_sufficient,
        "minimum_for_safe": SAFE_MIN_CONFIDENCE,
        "measured_signals": {signal: normalized[signal]["confidence"] for signal in measured},
    }

    final_summary = summary or _default_summary(verdict)
    if verdict == "INSUFFICIENT_DATA":
        details = []
        if unknown:
            details.append("chưa có bằng chứng bắt buộc cho: " + ", ".join(unknown))
        if unscored:
            details.append("signal chưa đủ metric/provenance để chấm: " + ", ".join(unscored))
        if not complete and not unknown and not unscored:
            details.append("coverage có lỗi evidence bắt buộc")
        if complete and not measured:
            details.append("không có signal evidence nào được đo")
        elif complete and not signal_confidence_high:
            details.append(f"độ tin cậy hiện tại là {confidence_level}, chưa đạt {SAFE_MIN_CONFIDENCE}")
        elif complete and not has_checked_clear_evidence:
            details.append("không có signal CHECKED_CLEAR được đo")
        if has_risk:
            details.append("đồng thời vẫn giữ nguyên các tín hiệu/cảnh báo rủi ro đã phát hiện")
        details.append("Trust Score được ẩn vì coverage/confidence chưa đủ")
        final_summary = final_summary.rstrip() + " " + "; ".join(details) + "; không thể kết luận an toàn."

    return {
        "kind": kind,
        "verdict": verdict,
        "trust_score": trust_score,
        "radar_metrics": radar_metrics,
        "summary": final_summary,
        "red_flags": output_flags,
        "evidence": output_evidence,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def _default_summary(verdict: str) -> str:
    return {
        "SAFE": "Đủ bằng chứng bắt buộc, độ tin cậy cao và chưa phát hiện tín hiệu rủi ro trong phạm vi kiểm tra.",
        "SUSPICIOUS": "Có dấu hiệu cần kiểm tra thêm; không cung cấp thông tin nhạy cảm.",
        "DANGER": "Nhiều dấu hiệu rủi ro nghiêm trọng; không truy cập hoặc chuyển tiền.",
        "INSUFFICIENT_DATA": "Chưa đủ bằng chứng hoặc độ tin cậy để đưa ra kết luận an toàn.",
    }[verdict]
