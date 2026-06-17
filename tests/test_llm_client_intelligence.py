import pytest
from unittest.mock import MagicMock, patch
from pathlib import Path
from src.llm_client.client import LLMClient, SASTResult, Vulnerability

@pytest.fixture
def mock_llm_client(tmp_path):
    # Create a temporary prompts file
    prompts_dir = tmp_path / "prompts"
    prompts_dir.mkdir()
    prompts_file = prompts_dir / "system_prompts.yaml"
    
    prompts_content = """
sast_auditor:
  system: "You are a hacker."
  examples:
    - input: "code"
      output: "vulnerability"
"""
    prompts_file.write_text(prompts_content)
    
    client = LLMClient(
        api_url="http://localhost:1234/v1",
        prompts_path=prompts_dir / "system_prompts.yaml"
    )
    return client

def test_load_prompts(mock_llm_client):
    assert mock_llm_client._system_prompt == "You are a hacker."
    assert len(mock_llm_client._examples) == 1
    assert mock_llm_client._examples[0]["user"] == "code"
    assert mock_llm_client._examples[0]["assistant"] == "vulnerability"

@patch("src.llm_client.client.OpenAI")
def test_scan_chunk_message_construction(mock_openai_class, mock_llm_client):
    mock_openai_instance = mock_openai_class.return_value
    mock_completion = MagicMock()
    
    # Mock the response structure
    # Note: The response structure is complex, we need to mock the chain of calls
    mock_completion.choices = [
        MagicMock(message=MagicMock(content='{"vulnerabilities": [], "scan_metadata": {"status": "success"}}'))
    ]
    mock_openai_instance.chat.completions.create.return_value = mock_completion
    
    # Inject the mock client into the client instance to ensure the test uses the mock
    mock_llm_client.client = mock_openai_instance

    mock_llm_client.scan_chunk("print('hello')", "python")

    # Check if messages were constructed correctly
    # 1 (system) + 1 (example user) + 1 (example assistant) + 1 (user code) = 4 messages
    args, kwargs = mock_openai_instance.chat.completions.create.call_args
    messages = kwargs['messages']
    
    assert len(messages) == 4
    assert messages[0]["role"] == "system"
    assert messages[1]["role"] == "user"
    assert messages[2]["role"] == "assistant"
    assert messages[3]["role"] == "user"
    assert "print('hello')" in messages[3]["content"]
