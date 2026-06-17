"""Integration test: Real LLM scan via LM Studio.

Tests the full SAST pipeline with a real LM Studio server.
Requires LM Studio running at http://127.0.0.1:8000/v1

Usage:
    uv run python -m pytest tests/test_llm_integration.py -v -s
"""

import asyncio
import logging
from pathlib import Path

import pytest

from src.agent.scanner import SASTScanner

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)

# Vulnerable Python code for testing
VULNERABLE_CODE = """\
import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

def get_user(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection vulnerability
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)
    return cursor.fetchone()

@app.route("/exec")
def run_command():
    cmd = request.args.get("cmd", "")
    # Command Injection vulnerability
    os.system(cmd)
    return "OK"

@app.route("/file")
def read_file():
    filename = request.args.get("name", "")
    # Path Traversal vulnerability
    with open(f"/data/{filename}", "r") as f:
        return f.read()

PASSWORD = "admin123"  # Hardcoded Secret
API_KEY = "sk-proj-abc123def456"  # Hardcoded Secret

if __name__ == "__main__":
    app.run(debug=True)
"""


@pytest.fixture
def vulnerable_file(tmp_path):
    """Create a vulnerable Python file for scanning."""
    f = tmp_path / "vulnerable_app.py"
    f.write_text(VULNERABLE_CODE, encoding="utf-8")
    return tmp_path


class TestLLMIntegration:
    """Integration tests requiring a running LM Studio server."""

    @pytest.fixture(autouse=True)
    def check_llm_server(self):
        """Skip tests if LLM server is not running."""
        import httpx
        try:
            r = httpx.get("http://127.0.0.1:8000/v1/models", timeout=5.0)
            assert r.status_code == 200
        except Exception:
            pytest.skip("LM Studio not running at http://127.0.0.1:8000")

    def test_scan_finds_sql_injection(self, vulnerable_file):
        """Test that scanner detects SQL Injection (CWE-89)."""
        scanner = SASTScanner(
            api_url="http://127.0.0.1:8000/v1",
            confidence_threshold=0.5,
            concurrency=2,
            cache_enabled=False,
        )

        results = []
        def progress_cb(**kwargs):
            logger.info(f"Progress: {kwargs}")

        vulnerabilities = scanner.scan_directory(vulnerable_file, progress_callback=progress_cb)
        
        # Should find at least one vulnerability
        assert len(vulnerabilities) > 0, "Expected at least one vulnerability in the test code"
        
        cwe_ids = [v.cwe_id for v in vulnerabilities]
        logger.info(f"Found {len(vulnerabilities)} vulnerabilities: {cwe_ids}")
        
        # Should detect SQL Injection
        assert any("89" in cwe for cwe in cwe_ids), f"Expected CWE-89 (SQL Injection) in {cwe_ids}"

    def test_scan_finds_hardcoded_secrets(self, vulnerable_file):
        """Test that scanner detects Hardcoded Secrets (CWE-798)."""
        scanner = SASTScanner(
            api_url="http://127.0.0.1:8000/v1",
            confidence_threshold=0.5,
            concurrency=2,
            cache_enabled=False,
        )

        vulnerabilities = scanner.scan_directory(vulnerable_file)
        
        cwe_ids = [v.cwe_id for v in vulnerabilities]
        logger.info(f"CWE IDs found: {cwe_ids}")
        
        # Should detect hardcoded secrets
        assert any("798" in cwe or "321" in cwe for cwe in cwe_ids), \
            f"Expected CWE-798 or CWE-321 (Hardcoded Secrets) in {cwe_ids}"

    def test_vulnerability_has_reasoning(self, vulnerable_file):
        """Test that each vulnerability has Chain-of-Thought reasoning."""
        scanner = SASTScanner(
            api_url="http://127.0.0.1:8000/v1",
            confidence_threshold=0.5,
            concurrency=2,
            cache_enabled=False,
        )

        vulnerabilities = scanner.scan_directory(vulnerable_file)
        
        for v in vulnerabilities:
            assert v.reasoning, f"Vulnerability {v.cwe_id} missing reasoning"
            assert len(v.reasoning) > 20, f"Reasoning too short for {v.cwe_id}"
            assert v.remediation, f"Vulnerability {v.cwe_id} missing remediation"
            logger.info(f"CWE {v.cwe_id}: reasoning={v.reasoning[:80]}...")

    def test_vulnerability_has_correct_fields(self, vulnerable_file):
        """Test that vulnerabilities have all required fields."""
        scanner = SASTScanner(
            api_url="http://127.0.0.1:8000/v1",
            confidence_threshold=0.5,
            concurrency=2,
            cache_enabled=False,
        )

        vulnerabilities = scanner.scan_directory(vulnerable_file)
        
        for v in vulnerabilities:
            assert v.cwe_id, "Missing cwe_id"
            assert v.owasp_category, "Missing owasp_category"
            assert v.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"), f"Invalid severity: {v.severity}"
            assert 0.0 <= v.confidence <= 1.0, f"Invalid confidence: {v.confidence}"
            assert v.line_start >= 1, f"Invalid line_start: {v.line_start}"
            assert v.line_end >= 1, f"Invalid line_end: {v.line_end}"

    def test_progress_callback_works(self, vulnerable_file):
        """Test that progress callback is called during scanning."""
        scanner = SASTScanner(
            api_url="http://127.0.0.1:8000/v1",
            confidence_threshold=0.5,
            concurrency=2,
            cache_enabled=False,
        )

        progress_calls = []
        def progress_cb(**kwargs):
            progress_calls.append(kwargs)

        scanner.scan_directory(vulnerable_file, progress_callback=progress_cb)
        
        assert len(progress_calls) > 0, "Progress callback was never called"
        logger.info(f"Progress callback called {len(progress_calls)} times")