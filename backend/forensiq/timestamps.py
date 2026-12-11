import re
from datetime import datetime


TIMESTAMP_PATTERNS = (
    r"\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}[ T]\d{1,2}:\d{2}"
    r"(?::\d{2}(?:\.\d+)?)?(?:\s*[AP]M)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    r"\b\d{1,2}[-/]\d{1,2}[-/]20\d{2}[ T]\d{1,2}:\d{2}"
    r"(?::\d{2}(?:\.\d+)?)?(?:\s*[AP]M)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    r"\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}\b"
)


def parse_timestamp(value):
    if not value:
        return None
    candidate = re.sub(r"(?i)z$", "+00:00", value).replace("/", "-")
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        pass

    # Slash dates prefer month-first; dashed dates retain the legacy day-first preference.
    date_formats = ("%m-%d-%Y", "%d-%m-%Y") if "/" in value else (
        "%d-%m-%Y", "%m-%d-%Y"
    )
    time_formats = (
        "%H:%M:%S.%f", "%H:%M:%S", "%H:%M",
        "%I:%M:%S.%f %p", "%I:%M:%S %p", "%I:%M %p",
        "%I:%M:%S.%f%p", "%I:%M:%S%p", "%I:%M%p"
    )
    for date_format in date_formats:
        for time_format in time_formats:
            for zone_format in ("%z", ""):
                try:
                    return datetime.strptime(
                        candidate, f"{date_format} {time_format}{zone_format}"
                    )
                except ValueError:
                    continue
        try:
            return datetime.strptime(candidate, date_format)
        except ValueError:
            continue
    return None


def extract_timestamp(content):
    first_invalid = None
    for pattern in TIMESTAMP_PATTERNS:
        for match in re.finditer(pattern, content, flags=re.I):
            candidate = match.group(0)
            if parse_timestamp(candidate):
                return candidate, "valid"
            if first_invalid is None:
                first_invalid = candidate
    return (first_invalid, "invalid") if first_invalid else (None, "missing")
