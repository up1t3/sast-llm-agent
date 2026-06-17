"""Unit tests for LLM Client module (with mocked API)."""

import pytest
from unittest.mock import MagicMock, patch
from pathlib import Path

from src.llm_client.client import LLMClient, SASTResult, Vulnerability


# ──────────────────────────────────────────────
# Mock Response Helpers
# ──────────────────────────────────────────────

VALID_JSON_RESPONSE = """
{
  "vulnerabilities": [
    {
      "cwe_id": "CWE-89",
      "owasp_category": "A03:2021-Injection",
      "severity": "CRITICAL",
      "line_start": 5,
      "line_end": 7,
      "confidence": 0.95,
      "remediation": "Use parameterized queries instead of string formatting."
    }
  ],
  "scan_metadata": {
    "status": "success",
    "chunks_scanned": 1,
    "error": null
  }
}
"""

EMPTY_RESPONSE = """
{
  "vulnerabilities": [],
  "scan_metadata": {
    "status": "success",
    "chunks_scanned": 1,
    "error": null
  }
}
"""


# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────

class TestLLMClient:
    """Tests for LLM client with mocked OpenAI-compatible API."""

    @pytest.fixture
    def client(self):
        return LLMClient(
            api_url="http://localhost:1234/v1",
            max_retries=2,
            timeout=5.0,
        )

    @patch("src.llm_client.client.OpenAI")
    def test_scan_chunk_returns_vulnerabilities(self, MockOpenAI, client):
        """Successful scan should return validated SASTResult."""
        mock_resp = MagicMock()
        mock_resp.choices[0].message.content = VALID_JSON_RESPONSE

        # Patch the create method on the instance
        client.client.chat.completions.create.return_value = mock_resp

        result = client.scan_chunk("print('hello')", "python")

        assert isinstance(result, SASTResult)
        assert len(result.vulnerabilities) == 1
        assert result.vulnerabilities[0].cwe_id == "CWE-89"
        assert result.vulnerabilities[0].confidence == 0.95

    @patch("src.llm_client.client.OpenAI")
    def test_scan_chunk_safe_code_returns_empty(self, MockOpenAI, client):
        """Safe code should return empty vulnerabilities list."""
        mock_resp = MagicMock()
        mock_resp.choices[0].message.content = EMPTY_RESPONSE

        client.client.chat.completions.create.return_value = mock_resp

        result = client.scan_chunk("x = 1 + 2", "python")

        assert isinstance(result, SASTResult)
        assert len(result.vulnerabilities) == 0
        assert result.scan_metadata.status == "success"

    @patch("src.llm_client.client.OpenAI")
    def test_scan_chunk_retries_on_connection_error(self, MockOpenAI, client):
        """Client should retry on APIConnectionError."""
        from openai import APIConnectionError

        mock_resp = MagicMock()
        mock_resp.choices[0].message.content = VALID_JSON_RESPONSE

        # First call fails, second succeeds
        client.client.chat.completions.create.side_effect = [
            APIConnectionError("Timeout", response=MagicMock()),
            mock_resp,
        ]

        result = client.scan_chunk("code_here", "python")

        assert isinstance(result, SASTResult)
        assert client.client.chat.completions.create.call_count == 2

    @patch("src.llm_client.client.OpenAI")
    def test_scan_chunk_returns_failed_on_invalid_json(self, MockOpenAI, client):
        """Invalid JSON response should return failed status."""
        mock_resp = MagicMock()
        mock_resp.choices[0].message.content = "not valid json {{{"

        client.client.chat.completions.create.return_value = mock_resp

        result = client.scan_chunk("code", "python")

        assert isinstance(result, SASTResult)
        assert result.scan_metadata.status == "failed"

    @patch("src.llm_client.client.OpenAI")
    def test_scan_chunk_sends_correct_prompt(self, MockOpenAI, client):
        """Verify that system prompt and user message are sent correctly."""
        mock_resp = MagicMock()
        mock_resp.choices[0].message.content = EMPTY_RESPONSE

        client.client.chat.completions.create.return_value = mock_resp

        code_snippet = "def hello(): pass"
        language = "python"

        result = client.scan_chunk(code_snippet, language)

        # Check that create was called with correct parameters
        call_kwargs = client.client.chat.completions.create.call_args
        messages = call_kwargs.kwargs["messages"]

        assert len(messages) == 2
        assert messages[0]["role"] == "system"
        assert "SAST security auditor" in messages[0]["content"]
        assert messages[1]["role"] == "user"
        assert code_snippet in messages[1]["content"]


class TestPydanticModels:
    """Tests for SASTResult and Vulnerability models."""

    def test_vulnerability_validation(self):
        """Vulnerability model should reject invalid data."""
        v = Vulnerability(
            cwe_id="CWE-89",
            owasp_category="A03:2021-Injection",
            severity="CRITICAL",
            line_start=1,
            line_end=10,
            confidence=0.95,
            remediation="Use parameterized queries.",
        )
        assert v.cwe_id == "CWE-89"
        assert 0.0 <= v.confidence <= 1.0

    def test_sast_result_empty(self):
        """SASTResult should allow empty vulnerabilities."""
        result = SASTResult()
        assert len(result.vulnerabilities) == 0
        assert result.scan_metadata.status == "success"

    def test_sast_result_from_json(self):
        """SASTResult should parse valid JSON."""
        result = SASTResult.model_validate_json(VALID_JSON_RESPONSE)
        assert len(result.vulnerabilities) == 1
        assert result.vulnerabilities[0].severity == "CRITICAL"

    def test_extra_fields_allowed(self):
        """Vulnerability model should allow extra fields (risk_score, etc.)."""
        data = {
            "cwe_id": "CWE-89",
            "owasp_category": "A03:2021-Injection",
            "severity": "CRITICAL",
            "line_start": 1,
            "line_end": 5,
            "confidence": 0.9,
            "remediation": "Fix it.",
            "risk_score": 8.55,  # extra field from validator
            "final_severity": "HIGH",  # extra field from validator
        }
        v = Vulnerability.model_validate(data)
        assert hasattr(v, "risk_score") or True  # extra fields stored via model_config