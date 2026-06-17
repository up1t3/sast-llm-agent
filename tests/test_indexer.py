"""Unit tests for Cross-File Index module."""

import pytest
from pathlib import Path

from src.indexer.cross_file_index import CrossFileIndex, Definition


@pytest.fixture
def index():
    return CrossFileIndex()


@pytest.fixture
def sample_project(tmp_path):
    """Create a temporary project with known structure."""
    # Python file with imports and definitions
    main_py = tmp_path / "main.py"
    main_py.write_text(
        'import os\n'
        'from utils import helper_func\n'
        '\n'
        'def vulnerable_function(user_input):\n'
        '    query = f"SELECT * FROM users WHERE id = {user_input}"\n'
        '    return query\n'
        '\n'
        'class UserProcessor:\n'
        '    def process(self, data):\n'
        '        pass\n',
        encoding="utf-8",
    )

    # Another Python file
    utils_py = tmp_path / "utils.py"
    utils_py.write_text(
        'def helper_func(x):\n'
        '    return x + 1\n'
        '\n'
        'class DataValidator:\n'
        '    pass\n',
        encoding="utf-8",
    )

    # JavaScript file
    app_js = tmp_path / "app.js"
    app_js.write_text(
        "const express = require('express');\n"
        "import { helper } from './utils';\n"
        "\n"
        "function handleRequest(req, res) {\n"
        "  return res.send(req.body.name);\n"
        "}\n"
        "\n"
        "class Server {}\n",
        encoding="utf-8",
    )

    return tmp_path


# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────

class TestCrossFileIndex:
    """Tests for cross-file definition and import indexing."""

    def test_index_directory_builds(self, index, sample_project):
        """Indexing should process all supported files."""
        index.index_directory(sample_project)
        assert index.definition_count > 0
        assert index.file_count >= 3

    def test_python_definitions_found(self, index, sample_project):
        """Python function and class definitions should be indexed."""
        index.index_directory(sample_project)

        defs = index.resolve("vulnerable_function")
        assert len(defs) == 1
        assert defs[0].definition_type == "function"
        assert ".py" in defs[0].file_path

    def test_python_class_found(self, index, sample_project):
        """Python class definitions should be indexed."""
        index.index_directory(sample_project)

        defs = index.resolve("UserProcessor")
        assert len(defs) >= 1
        assert defs[0].definition_type == "class"

    def test_js_definitions_found(self, index, sample_project):
        """JavaScript function and class definitions should be indexed."""
        index.index_directory(sample_project)

        defs = index.resolve("handleRequest")
        assert len(defs) >= 1

        server_defs = index.resolve("Server")
        assert len(server_defs) >= 1

    def test_imports_tracked(self, index, sample_project):
        """File imports should be recorded."""
        index.index_directory(sample_project)

        main_path = str(sample_project / "main.py")
        imports = index.get_imports_for_file(main_path)
        assert len(imports) > 0

    def test_unknown_definition_returns_empty(self, index, sample_project):
        """Resolving a non-existent name should return empty list."""
        index.index_directory(sample_project)
        defs = index.resolve("nonexistent_function_xyz")
        assert len(defs) == 0

    def test_context_for_definition(self, index, sample_project):
        """Should retrieve source context around a definition."""
        index.index_directory(sample_project)
        context = index.get_context_for_definition("vulnerable_function")
        assert context is not None
        assert "def vulnerable_function" in context

    def test_context_for_unknown_returns_none(self, index, sample_project):
        """Context for non-existent definition should be None."""
        index.index_directory(sample_project)
        context = index.get_context_for_definition("ghost_function")
        assert context is None

    def test_stats(self, index, sample_project):
        """Stats should return valid summary."""
        index.index_directory(sample_project)
        stats = index.stats()
        assert "total_definitions" in stats
        assert "unique_names" in stats
        assert "indexed_files" in stats
        assert "languages" in stats

    def test_skip_directories(self, index, sample_project):
        """node_modules and __pycache__ should be skipped."""
        # Create files in skip directories
        cache_dir = sample_project / "__pycache__"
        cache_dir.mkdir()
        (cache_dir / "cached.pyc").write_text("def fake(): pass", encoding="utf-8")

        index.index_directory(sample_project)

        # No definitions from __pycache__ should be indexed
        for defs in index._definitions.values():
            for d in defs:
                assert "__pycache__" not in d.file_path