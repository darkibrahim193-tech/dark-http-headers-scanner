"""JSON report generation."""
import json


def generate_json_report(result):
    return json.dumps(result, indent=2, ensure_ascii=False)
