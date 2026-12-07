"""Best-effort portable worker quotas; reports unsupported/partial limits honestly."""
from __future__ import annotations

import os


def apply_worker_limits(cpu_seconds: int, address_space_bytes: int) -> dict[str, object]:
    result: dict[str, object] = {
        "platform": os.name,
        "cpu_seconds": None,
        "address_space_bytes": None,
        "status": "unavailable",
    }
    if os.name != "posix":
        result["reason"] = "resource_limits_not_supported_on_this_platform"
        return result
    try:
        import resource
    except ImportError:
        result["reason"] = "resource_module_unavailable"
        return result

    requested = (
        ("cpu_seconds", getattr(resource, "RLIMIT_CPU", None), int(cpu_seconds)),
        ("address_space_bytes", getattr(resource, "RLIMIT_AS", None), int(address_space_bytes)),
    )
    failures = []
    for name, limit_id, target in requested:
        if limit_id is None or target <= 0:
            failures.append(name)
            continue
        try:
            _soft, hard = resource.getrlimit(limit_id)
            effective_hard = target if hard == resource.RLIM_INFINITY else min(target, hard)
            effective_soft = min(target, effective_hard)
            resource.setrlimit(limit_id, (effective_soft, effective_hard))
            result[name] = effective_soft
        except (OSError, ValueError, resource.error):
            failures.append(name)

    if not failures:
        result["status"] = "applied"
    elif any(result[name] is not None for name, _, _ in requested):
        result["status"] = "partial"
        result["reason"] = "one_or_more_resource_limits_failed"
    else:
        result["reason"] = "resource_limit_application_failed"
    return result
