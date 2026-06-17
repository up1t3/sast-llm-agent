"""Unit tests for the CodeChunker module."""

import pytest
from pathlib import Path
from src.parser.chunker import CodeChunker, Chunk


@pytest.fixture
def chunker():
    return CodeChunker(max_chunk_size=500)


@pytest.fixture
def tmp_python_file(tmp_path):
    """Create a temporary Python file with known content."""
    content = '''\
import os

def vulnerable_function(user_input):
    query = f"SELECT * FROM users WHERE id = {user_input}"
    return query

def safe_function(name):
    greeting = f"Hello, {{name}}!"
    return greeting

class MyClass:
    def method_one(self):
        pass

    def method_two(self):
        x = 1 + 2
        return x
'''
    file_path = tmp_path / "sample.py"
    file_path.write_text(content, encoding="utf-8")
    return file_path


class TestCodeChunker:
    """Tests for chunking logic."""

    def test_detect_language_python(self):
        assert CodeChunker.detect_language(Path("app.py")) == "python"

    def test_detect_language_javascript(self):
        assert CodeChunker.detect_language(Path("index.js")) == "javascript"

    def test_detect_language_unsupported(self):
        assert CodeChunker.detect_language(Path("readme.md")) is None

    def test_chunk_file_returns_chunks(self, chunker, tmp_python_file):
        chunks = chunker.chunk_file(tmp_python_file)
        assert len(chunks) > 0
        for chunk in chunks:
            assert isinstance(chunk, Chunk)
            assert chunk.language == "python"
            assert chunk.file_path == str(tmp_python_file)
            assert len(chunk.code) <= chunker.max_chunk_size

    def test_chunk_hashes_are_unique(self, chunker, tmp_python_file):
        chunks = chunker.chunk_file(tmp_python_file)
        hashes = [c.chunk_hash for c in chunks]
        assert len(hashes) == len(set(hashes))

    def test_empty_file_returns_no_chunks(self, chunker, tmp_path):
        empty_file = tmp_path / "empty.py"
        empty_file.write_text("", encoding="utf-8")
        chunks = chunker.chunk_file(empty_file)
        assert len(chunks) == 0

    def test_unsupported_extension_returns_empty(self, chunker, tmp_path):
        readme = tmp_path / "notes.txt"
        readme.write_text("some text", encoding="utf-8")
        chunks = chunker.chunk_file(readme)
        assert len(chunks) == 0