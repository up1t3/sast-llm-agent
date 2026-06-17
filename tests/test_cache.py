"""Unit tests for Cache module (SQLite result storage)."""

import pytest
from pathlib import Path
import tempfile

from src.cache.result_cache import ResultCache


@pytest.fixture
def cache(tmp_path):
    """Create a temporary cache instance."""
    db_path = tmp_path / "test_results.db"
    c = ResultCache(db_path=db_path)
    yield c
    c.close()


class TestResultCache:
    """Tests for SQLite-backed result caching."""

    def test_initialize_creates_db(self, cache, tmp_path):
        assert cache.db_path.exists()
        assert cache._conn is not None

    def test_set_and_get(self, cache):
        result = {"vulnerabilities": [{"cwe_id": "CWE-89"}]}
        cache.set("hash123", "/app/main.py", result)

        retrieved = cache.get("hash123")
        assert retrieved is not None
        assert retrieved["vulnerabilities"][0]["cwe_id"] == "CWE-89"

    def test_get_missing_returns_none(self, cache):
        assert cache.get("nonexistent_hash") is None

    def test_overwrite_existing(self, cache):
        cache.set("hash1", "/app/a.py", {"status": "old"})
        cache.set("hash1", "/app/b.py", {"status": "new"})

        retrieved = cache.get("hash1")
        assert retrieved["status"] == "new"

    def test_invalidate_all(self, cache):
        cache.set("h1", "/x.py", {})
        cache.set("h2", "/y.py", {})
        count = cache.invalidate()
        assert count == 2
        assert cache.get("h1") is None

    def test_invalidate_pattern(self, cache):
        cache.set("h1", "/src/bad.py", {})
        cache.set("h2", "/src/good.py", {})
        cache.set("h3", "/lib/other.js", {})

        count = cache.invalidate("%/bad%")
        assert count == 1
        assert cache.get("h1") is None
        assert cache.get("h2") is not None

    def test_stats(self, cache):
        cache.set("a", "/x.py", {})
        cache.set("b", "/x.py", {})  # same file, different hash
        cache.set("c", "/y.js", {})

        stats = cache.stats()
        assert stats["total_entries"] == 3
        assert stats["unique_files"] == 2
        assert stats["disk_size_kb"] > 0

    def test_close_reopens_cleanly(self, tmp_path):
        db_path = tmp_path / "close_test.db"
        c1 = ResultCache(db_path=db_path)
        c1.set("test", "/z.py", {"data": 42})
        c1.close()

        # Reopen and verify data persists
        c2 = ResultCache(db_path=db_path)
        assert c2.get("test")["data"] == 42
        c2.close()