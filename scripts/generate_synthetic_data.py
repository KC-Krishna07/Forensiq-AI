"""Generate a deterministic fictional dataset for demos and retrieval evaluation."""
import argparse
import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PEOPLE = [
    ("Maya Rao", "maya.rao@example.test", "+91 90000 10001"),
    ("Arjun Sen", "arjun.sen@example.test", "+91 90000 10002"),
    ("Nina Das", "nina.das@example.test", "+91 90000 10003"),
    ("Kabir Shah", "kabir.shah@example.test", "+91 90000 10004"),
    ("Ira Menon", "ira.menon@example.test", "+91 90000 10005")
]
EVENTS = [
    "sent message", "received call", "visited website",
    "card transaction", "contact sync", "login event"
]
SITES = [
    "https://portal.example.test/login",
    "https://shop.example.test/order",
    "https://news.example.test/article",
    "https://mail.example.test/inbox"
]


def generate(output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    start = datetime(2025, 1, 1, 8, 0)
    for index in range(5000):
        person = PEOPLE[index % len(PEOPLE)]
        other = PEOPLE[(index * 3 + 1) % len(PEOPLE)]
        when = start + timedelta(minutes=index * 7)
        event_type = EVENTS[index % len(EVENTS)]
        if event_type == "sent message":
            detail = (
                f'{person[0]} sent message to {other[0]} ({other[1]}): '
                f'"Please review case reference Q-{index:05d}."'
            )
        elif event_type == "received call":
            detail = (
                f"{person[0]} received call from {other[2]} ({other[1]}), "
                f"duration {2 + index % 35} minutes."
            )
        elif event_type == "visited website":
            detail = (
                f"{person[0]} visited {SITES[index % len(SITES)]} "
                f"from device DEV-{index % 17:02d}."
            )
        elif event_type == "card transaction":
            detail = (
                f"{person[0]} transaction TX-{index:06d} amount INR "
                f"{120 + (index * 13) % 9500} at Merchant-{index % 19:02d}."
            )
        elif event_type == "contact sync":
            detail = (
                f"Contact sync for {person[0]} included {other[1]} "
                f"and phone {other[2]}."
            )
        else:
            detail = (
                f"{person[0]} login event at {when.isoformat()} "
                f"from IP 192.0.2.{1 + index % 250}."
            )
        rows.append({
            "timestamp": when.isoformat(),
            "event_type": event_type,
            "person": person[0],
            "details": detail,
            "record_number": index + 1
        })

    events_path = output_dir / "synthetic_events.csv"
    with events_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)

    contacts_path = output_dir / "synthetic_contacts.json"
    with contacts_path.open("w", encoding="utf-8") as stream:
        json.dump(
            [{"name": person[0], "email": person[1], "phone": person[2]} for person in PEOPLE],
            stream,
            indent=2
        )
    return events_path, contacts_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "data" / "sample",
        help="Directory for generated CSV/JSON files (defaults to data/sample)."
    )
    args = parser.parse_args()
    events_path, contacts_path = generate(args.output_dir)
    print(f"Created 5000 fictional event records in {events_path.parent.resolve()}")
    print(f"Created contact fixture in {contacts_path.name}")


if __name__ == "__main__":
    main()
