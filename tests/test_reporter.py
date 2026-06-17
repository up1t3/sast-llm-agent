"""Unit tests for SARIF Reporter module."""

import json
import pytest
from pathlib import Path

from src.reporters.sarif import SarifReporter, SEVERITY_MAP
from src.llm_client.client import Vulnerability


# ──────────────────────────────────────────────
# Test Fixtures
# ──────────────────────────────────────────────

@pytest.fixture
def sample_vulnerabilities():
    """Return a list of mock vulnerability findings."""
    return [
        Vulnerability(
            cwe_id="CWE-89",
            owasp_category="A03:2021-Injection",
            severity="CRITICAL",
            line_start=5,
            line_end=7,
            confidence=0.95,
            remediation="Use parameterized queries.",
            file_path="/app/views.py",
        ),
        Vulnerability(
            cwe_id="CWE-79",
            owasp_category="A03:2021-Injection",
            severity="HIGH",
            line_start=20,
            line_end=22,
            confidence=0.80,
            remediation="Escape HTML output.",
            file_path="/app/templates.py",
        ),
    ]


@pytest.fixture
def reporter(tmp_path):
    """Create a SARIF reporter with a temporary output path."""
    out_path = tmp_path / "test-report.sarif"
    return SarifReporter(output_path=out_path)


# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────

class TestSarifReporter:
    """Tests for SARIF 2.1.0 report generation."""

    def test_generate_creates_file(self, reporter, sample_vulnerabilities):
        """Report generation should create a file on disk."""
        path = reporter.generate(sample_vulnerabilities)
        assert Path(path).exists()

    def test_generate_valid_json(self, reporter, sample_vulnerabilities):
        """Generated report should be valid JSON."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        assert isinstance(data, dict)

    def test_generate_has_sarif_version(self, reporter, sample_vulnerabilities):
        """Report should declare SARIF 2.1.0 version."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        assert data.get("version") == "2.1.0"

    def test_generate_has_runs(self, reporter, sample_vulnerabilities):
        """Report should contain runs array."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        assert "runs" in data
        assert len(data["runs"]) >= 1

    def test_generate_has_results(self, reporter, sample_vulnerabilities):
        """Report should contain vulnerability results."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        run = data["runs"][0]
        assert "results" in run
        assert len(run["results"]) == 2

    def test_generate_tool_metadata(self, reporter, sample_vulnerabilities):
        """Report should contain tool metadata."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        driver = data["runs"][0]["tool"]["driver"]
        assert driver["name"] == "sast-llm-agent"

    def test_generate_severity_mapping(self, reporter, sample_vulnerabilities):
        """CRITICAL severity should map to 'error' level in SARIF."""
        reporter.generate(sample_vulnerabilities)
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        results = data["runs"][0]["results"]

        # First finding is CRITICAL → should be 'error'
        assert results[0]["level"] == "error"
        # Second finding is HIGH → should be 'warning'
        assert results[1]["level"] == "warning"

    def test_generate_creates_parent_dir(self, tmp_path, sample_vulnerabilities):
        """Reporter should create nested output directories."""
        out_path = tmp_path / "nested" / "dir" / "report.sarif"
        reporter = SarifReporter(output_path=out_path)
        reporter.generate(sample_vulnerabilities)
        assert out_path.exists()

    def test_generate_empty_findings(self, reporter):
        """Empty findings should produce valid (but empty) report."""
        path = reporter.generate([])
        with open(reporter.output_path, "r") as f:
            data = json.load(f)
        assert len(data["runs"][0]["results"]) == 0


class TestSeverityMapping:
    """Tests for severity → SARIF level mapping."""

    def test_critical_maps_to_error(self):
        assert SEVERITY_MAP["CRITICAL"] == "error"

    def test_high_maps_to_warning(self):
        assert SEVERITY_MAP["HIGH"] == "warning"

    def test_medium_maps_to_warning(self):
        assert SEVERITY_MAP["MEDIUM"] == "warning"

    def test_low_maps_to_note(self):
        assert SEVERITY_MAP["LOW"] == "note"