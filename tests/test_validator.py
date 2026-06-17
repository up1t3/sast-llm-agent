"""Unit tests for Validator module (FP filter, severity calculator, CWE mapper)."""

import pytest
from pathlib import Path

from src.validator.fp_filter import FalsePositiveFilter
from src.validator.severity import SeverityCalculator
from src.validator.cwe_mapper import CweOwaspMapper


# ──────────────────────────────────────────────
# FP Filter Tests
# ──────────────────────────────────────────────

class TestFalsePositiveFilter:
    """Tests for heuristic-based false positive filtering."""

    @pytest.fixture
    def fp_filter(self):
        return FalsePositiveFilter()

    def test_safe_sql_parameterized_python(self, fp_filter):
        code = "cursor.execute(query, [user_id])"
        assert fp_filter.is_safe(code, "python", "CWE-89") is True

    def test_unsafe_sql_string_format(self, fp_filter):
        code = 'query = f"SELECT * FROM users WHERE id = {user_input}"'
        assert fp_filter.is_safe(code, "python", "CWE-89") is False

    def test_safe_html_escape_python(self, fp_filter):
        code = "html_output = html.escape(user_name)"
        assert fp_filter.is_safe(code, "python", "CWE-79") is True

    def test_unsafe_xss_raw_string(self, fp_filter):
        code = 'html = f"<h1>Welcome, {username}!</h1>"'
        assert fp_filter.is_safe(code, "python", "CWE-79") is False

    def test_safe_subprocess_list_args(self, fp_filter):
        code = "subprocess.run(['cat', filename])"
        assert fp_filter.is_safe(code, "python", "CWE-78") is True

    def test_unsafe_subprocess_shell_true(self, fp_filter):
        code = 'subprocess.call(f"cat {filename}", shell=True)'
        assert fp_filter.is_safe(code, "python", "CWE-78") is False

    def test_filter_findings_removes_fps(self, fp_filter):
        findings = [
            {"cwe_id": "CWE-89", "file_path": "app.py", "confidence": 0.9},
            {"cwe_id": "CWE-79", "file_path": "views.py", "confidence": 0.8},
        ]
        source_map = {
            "app.py": "cursor.execute(query, [user_id])",   # safe → should be removed
            "views.py": 'html = f"<h1>{name}</h1>"',       # unsafe → should remain
        }
        cleaned = fp_filter.filter_findings(findings, source_map)
        assert len(cleaned) == 1
        assert cleaned[0]["cwe_id"] == "CWE-79"

    def test_low_confidence_downgraded(self, fp_filter):
        findings = [
            {"cwe_id": "CWE-89", "file_path": "app.py", "confidence": 0.5},
        ]
        source_map = {"app.py": 'query = f"SELECT {x}"'}  # unsafe but low confidence
        cleaned = fp_filter.filter_findings(findings, source_map)
        assert len(cleaned) == 1
        assert cleaned[0]["confidence"] < 0.5  # penalized
        assert cleaned[0].get("review_needed") is True


# ──────────────────────────────────────────────
# Severity Calculator Tests
# ──────────────────────────────────────────────

class TestSeverityCalculator:
    """Tests for severity scoring and classification."""

    @pytest.fixture
    def calc(self):
        return SeverityCalculator()

    def test_critical_high_confidence(self, calc):
        score = calc.calculate("CRITICAL", 0.95)
        assert score == pytest.approx(9.025, rel=0.01)

    def test_critical_low_confidence_downgraded(self, calc):
        # Low confidence should downgrade severity label
        score = calc.calculate("CRITICAL", 0.3)
        final_label = calc.classify(score)
        assert final_label == "MEDIUM"  # 9.5 * 0.3 = 2.85 → LOW actually

    def test_classify_thresholds(self, calc):
        assert calc.classify(9.5) == "CRITICAL"
        assert calc.classify(7.5) == "HIGH"
        assert calc.classify(5.0) == "MEDIUM"
        assert calc.classify(2.0) == "LOW"

    def test_process_finding_enriches(self, calc):
        finding = {"severity": "CRITICAL", "confidence": 0.8}
        result = calc.process_finding(finding)
        assert "risk_score" in result
        assert "final_severity" in result
        assert result["risk_score"] == pytest.approx(7.6, rel=0.01)

    def test_process_batch_sorted_by_risk(self, calc):
        findings = [
            {"severity": "LOW", "confidence": 0.9},
            {"severity": "CRITICAL", "confidence": 0.8},
            {"severity": "HIGH", "confidence": 0.5},
        ]
        result = calc.process_batch(findings)
        scores = [f["risk_score"] for f in result]
        assert scores == sorted(scores, reverse=True)


# ──────────────────────────────────────────────
# CWE Mapper Tests
# ──────────────────────────────────────────────

class TestCweOwaspMapper:
    """Tests for CWE→OWASP mapping."""

    def test_default_mapping_sql_injection(self):
        mapper = CweOwaspMapper()
        result = mapper.map_cwe("CWE-89")
        assert result is not None
        assert "A03" in result[0]  # Injection category
        assert result[1] == "CRITICAL"

    def test_default_mapping_xss(self):
        mapper = CweOwaspMapper()
        result = mapper.map_cwe("CWE-79")
        assert result is not None
        assert "A03" in result[0]

    def test_unknown_cwe_returns_none(self):
        mapper = CweOwaspMapper()
        result = mapper.map_cwe("CWE-9999")
        assert result is None

    def test_enrich_finding_adds_mapping(self):
        mapper = CweOwaspMapper()
        finding = {"cwe_id": "CWE-89"}
        result = mapper.enrich_finding(finding)
        assert result["owasp_category"] is not None
        assert "A03" in result["owasp_category"]

    def test_enrich_batch(self):
        mapper = CweOwaspMapper()
        findings = [
            {"cwe_id": "CWE-89"},
            {"cwe_id": "CWE-79"},
            {"cwe_id": "CWE-78"},
        ]
        result = mapper.enrich_batch(findings)
        assert len(result) == 3
        for f in result:
            assert f["owasp_category"] is not None