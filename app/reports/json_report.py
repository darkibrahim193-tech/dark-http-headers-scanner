"""JSON report generation (Phase 06)."""
import json

from .common import (LIMITATIONS, TOOL_NAME, TOOL_VERSION,
                     generated_at, sanitize_json_value, validate_result)


def generate_json_report(result):
    """Valid machine-readable JSON; existing fields preserved."""
    validate_result(result)
    data = sanitize_json_value(dict(result))
    data.setdefault("tls", None)
    data.setdefault("warnings", [])
    data["limitations"] = list(LIMITATIONS)
    data["report_metadata"] = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "format": "json",
        "generated_at": generated_at(result),
        "scan_time": result.get("scan_time"),
    }
    return json.dumps(data, indent=2, ensure_ascii=False)
