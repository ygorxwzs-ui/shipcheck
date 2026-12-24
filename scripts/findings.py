"""Input contract for static scan reports and severity gates."""

ORDER = {"info": 1, "warn": 2, "crit": 3}


def validate_findings(findings):
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    for index, finding in enumerate(findings, 1):
        if not isinstance(finding, dict):
            raise ValueError(f"finding {index}: expected an object")
        for field in ("severity", "category", "rule", "file", "message"):
            value = finding.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"finding {index}: {field} must be a non-empty string")
        if finding["severity"] not in ORDER:
            raise ValueError(f"finding {index}: invalid severity")
        line = finding.get("line")
        if type(line) is not int or line < 0:
            raise ValueError(f"finding {index}: line must be a non-negative integer")
