"""SQLite-based cache for npm registry lookups."""

import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional


class PackageCache:
    """Cache for npm package registry check results."""

    def __init__(self, db_path: Path, ttl_hours: int = 24):
        self.db_path = db_path
        self.ttl_hours = ttl_hours
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS package_cache (
                    name TEXT PRIMARY KEY,
                    exists_on_npm INTEGER NOT NULL,
                    downloads INTEGER,
                    checked_at TEXT NOT NULL
                )
            """)
            conn.commit()

    def get(self, package_name: str) -> Optional[dict]:
        """Get cached result for package. Returns None if not found or expired."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM package_cache WHERE name = ?",
                (package_name,)
            )
            row = cursor.fetchone()

            if row is None:
                return None

            checked_at = datetime.fromisoformat(row["checked_at"])
            if datetime.now() - checked_at > timedelta(hours=self.ttl_hours):
                return None  # Expired

            return {
                "exists": bool(row["exists_on_npm"]),
                "downloads": row["downloads"],
                "checked_at": checked_at,
            }

    def set(self, package_name: str, exists: bool, downloads: Optional[int] = None) -> None:
        """Cache a registry check result."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO package_cache (name, exists_on_npm, downloads, checked_at)
                VALUES (?, ?, ?, ?)
                """,
                (package_name, int(exists), downloads, datetime.now().isoformat())
            )
            conn.commit()
