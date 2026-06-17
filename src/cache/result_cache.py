"""Result Cache — persistent storage for scan results via SQLite."""

import json
import logging
import sqlite3
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class ResultCache:
    """SQLite-backed cache for chunk analysis results.

    Prevents re-scanning identical code chunks across pipeline runs,
    significantly accelerating CI/CD execution time.
    """

    def __init__(self, db_path: Path = Path("cache/results.db")):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None
        self._initialize()

    # ──────────────────────────────────────────────
    # Lifecycle
    # ──────────────────────────────────────────────

    def _initialize(self) -> None:
        """Create database and tables if they don't exist."""
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")  # Better concurrent read performance

        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS chunk_results (
                chunk_hash    TEXT PRIMARY KEY,
                file_path     TEXT NOT NULL,
                result_json   TEXT NOT NULL,
                created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_file_path ON chunk_results(file_path);
        """)
        logger.debug(f"Cache initialized at {self.db_path}")

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    # ──────────────────────────────────────────────
    # Read / Write
    # ──────────────────────────────────────────────

    def get(self, chunk_hash: str) -> Optional[dict]:
        """Retrieve cached result for a chunk hash.

        Args:
            chunk_hash: SHA256 hash of the code chunk.

        Returns:
            Cached result dict or ``None`` if not found.
        """
        cursor = self._conn.execute(
            "SELECT result_json FROM chunk_results WHERE chunk_hash = ?",
            (chunk_hash,),
        )
        row = cursor.fetchone()

        if row:
            logger.debug(f"Cache HIT: {chunk_hash}")
            return json.loads(row[0])

        logger.debug(f"Cache MISS: {chunk_hash}")
        return None

    def set(self, chunk_hash: str, file_path: str, result: dict) -> None:
        """Store analysis result for a chunk.

        Args:
            chunk_hash: SHA256 hash of the code chunk.
            file_path: Original source file path.
            result: Analysis result dict (LLM response).
        """
        self._conn.execute(
            "INSERT OR REPLACE INTO chunk_results (chunk_hash, file_path, result_json) VALUES (?, ?, ?)",
            (chunk_hash, file_path, json.dumps(result)),
        )
        self._conn.commit()

    def invalidate(self, file_pattern: Optional[str] = None) -> int:
        """Remove cached results matching a file pattern.

        Args:
            file_pattern: SQL LIKE pattern for file paths (e.g., ``"%/src/utils%"``).

        Returns:
            Number of invalidated rows.
        """
        if file_pattern:
            cursor = self._conn.execute(
                "DELETE FROM chunk_results WHERE file_path LIKE ?",
                (file_pattern,),
            )
        else:
            cursor = self._conn.execute("DELETE FROM chunk_results")

        count = cursor.rowcount
        self._conn.commit()
        logger.info(f"Cache invalidated: {count} entries removed")
        return count

    def stats(self) -> dict:
        """Return cache statistics.

        Returns:
            Dict with ``total_entries``, ``unique_files``, and ``disk_size_kb``.
        """
        cursor = self._conn.execute("SELECT COUNT(*), COUNT(DISTINCT file_path) FROM chunk_results")
        total, unique_files = cursor.fetchone()

        disk_size = self.db_path.stat().st_size / 1024 if self.db_path.exists() else 0

        return {
            "total_entries": total,
            "unique_files": unique_files,
            "disk_size_kb": round(disk_size, 1),
        }