import re


_EVENT_PATTERNS = (
    ("message", r"\b(?:message|sms|chat|texted|messaged)\b"),
    ("call", r"\b(?:call|phone call|received call|dialled|dialed)\b"),
    ("web_visit", r"\b(?:visited website|web visit|browsed|visited https?://)\b"),
    ("transaction", r"\b(?:transaction|purchase|payment|transfer|invoice)\b"),
    ("login", r"\b(?:login|log in|sign[ -]?in|authentication)\b"),
    ("contact_sync", r"\b(?:contact sync|synced contacts|address book)\b"),
    ("email", r"\b(?:email|e-mail)\b"),
)


def classify_event_type(content: str, explicit: str | None = None) -> str:
    if explicit and explicit.strip():
        return re.sub(r"\s+", "_", explicit.strip().casefold())[:80]
    for event_type, pattern in _EVENT_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            return event_type
    return "unknown"
