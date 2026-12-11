"""Purge stale local accounts, or all account-owned data for a fresh start."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from forensiq import db


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--all-existing",
        action="store_true",
        help="also purge verified accounts and all cases/evidence in the configured data directory",
    )
    args = parser.parse_args()

    migrated = db.init_db()
    explicit = db.purge_users(all_existing=args.all_existing)
    totals = {
        key: migrated.get(key, 0) + explicit.get(key, 0)
        for key in ("users", "cases", "evidence_files", "records", "reports")
    }
    print(
        "Purged "
        f"{totals['users']} user(s), {totals['cases']} case(s), "
        f"{totals['evidence_files']} evidence file record(s), "
        f"{totals['records']} record(s), and {totals['reports']} report(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
