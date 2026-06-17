"""Code Chunker — AST-based code slicing using tree-sitter."""

import hashlib
import logging
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field
from tree_sitter import Language, Parser, Query, QueryCursor

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Supported Languages Registry
# ──────────────────────────────────────────────

LANGUAGE_EXTENSIONS: dict[str, list[str]] = {
    "python": [".py"],
    "javascript": [".js", ".jsx"],
    "typescript": [".ts", ".tsx"],
    "java": [".java"],
}


# ──────────────────────────────────────────────
# Data Models
# ──────────────────────────────────────────────

class Chunk(BaseModel):
    """A single code chunk ready for LLM analysis."""
    code: str = Field(description="Source code snippet")
    language: str = Field(description="Programming language (python, javascript, java)")
    file_path: str = Field(description="Original source file path")
    function_name: Optional[str] = Field(None, description="Function/method name if applicable")
    line_start: int = Field(ge=1, description="Start line in original file")
    line_end: int = Field(ge=1, description="End line in original file")
    chunk_hash: str = Field(description="SHA256 hash for caching deduplication")

    def __hash__(self):
        return hash(self.chunk_hash)


# ──────────────────────────────────────────────
# Tree-sitter Grammar Loader
# ──────────────────────────────────────────────

_GRAMMAR_CACHE: dict[str, Language] = {}


def _load_grammar(language_name: str) -> Optional[Language]:
    """Load tree-sitter grammar for a given language.

    Uses the ``tree_sitter`` package's built-in grammars when available.
    Falls back gracefully if grammar is not installed.
    Compatible with tree-sitter v0.21+ API.
    """
    if language_name in _GRAMMAR_CACHE:
        return _GRAMMAR_CACHE[language_name]

    try:
        if language_name == "python":
            import tree_sitter_python as tspython
            lang = Language(tspython.language())
        elif language_name == "javascript":
            import tree_sitter_javascript as tsjs
            lang = Language(tsjs.language())
        elif language_name == "typescript":
            import tree_sitter_typescript as tsts
            lang = Language(tsts.language_typescript())
        elif language_name == "java":
            import tree_sitter_java as tsjava
            lang = Language(tsjava.language())
        else:
            return None

        _GRAMMAR_CACHE[language_name] = lang
        logger.debug(f"Loaded tree-sitter grammar for {language_name}")
        return lang

    except ImportError:
        logger.warning(f"No tree-sitter grammar available for {language_name}, using fallback")
        return None


# ──────────────────────────────────────────────
# AST-based Extraction Queries (per language)
# ──────────────────────────────────────────────

EXTRACTION_QUERIES = {
    "python": """
        (function_definition name: (identifier) @name) @definition
        (class_definition name: (identifier) @name) @definition
    """,
    "javascript": """
        (function_declaration name: (identifier) @name) @definition
        (method_definition name: (property_identifier) @name) @definition
        (class_declaration name: (identifier) @name) @definition
    """,
    "typescript": """
        (function_declaration name: (identifier) @name) @definition
        (method_definition name: (property_identifier) @name) @definition
        (class_declaration name: (type_identifier) @name) @definition
    """,
    "java": """
        (method_declaration name: (identifier) @name) @definition
        (class_declaration name: (identifier) @name) @definition
    """,
}


# ──────────────────────────────────────────────
# Chunker Implementation
# ──────────────────────────────────────────────

class CodeChunker:
    """Parse source files into AST-based chunks for vulnerability analysis.

    Uses tree-sitter to extract function/method/class boundaries and ensures
    each chunk stays within the token limit for LLM processing.
    Falls back to line-based splitting if grammar is unavailable.
    """

    def __init__(self, max_chunk_size: int = 3500):
        self.max_chunk_size = max_chunk_size

    @staticmethod
    def detect_language(file_path: Path) -> Optional[str]:
        """Detect programming language from file extension."""
        ext = file_path.suffix.lower()
        for lang, extensions in LANGUAGE_EXTENSIONS.items():
            if ext in extensions:
                return lang
        return None

    def chunk_file(self, file_path: Path) -> list[Chunk]:
        """Parse a single source file and return AST-based chunks."""
        language = self.detect_language(file_path)
        if not language:
            return []

        try:
            source_code = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            logger.warning(f"Cannot decode binary/non-text file: {file_path}")
            return []

        grammar = _load_grammar(language)
        if grammar:
            try:
                chunks = self._extract_via_ast(grammar, source_code, language, str(file_path))
                logger.info(f"AST-chunked {file_path.name} -> {len(chunks)} chunks")
                return chunks
            except Exception as exc:
                logger.error(f"AST parsing failed for {file_path}: {exc}")

        # Fallback to line-based chunking
        lines = source_code.splitlines()
        chunks = self._split_into_chunks(lines, language, str(file_path))
        logger.info(f"Fallback-chunked {file_path.name} -> {len(chunks)} chunks (line-based)")
        return chunks

    def _extract_via_ast(
        self, grammar: Language, source_code: str, language: str, file_path: str
    ) -> list[Chunk]:
        """Extract function/method/class bodies via tree-sitter AST."""
        parser = Parser(grammar)
        tree = parser.parse(bytes(source_code, "utf-8"))
        root = tree.root_node

        query_str = EXTRACTION_QUERIES.get(language, "")
        if not query_str:
            return self._split_into_chunks(source_code.splitlines(), language, file_path)

        try:
            query = Query(grammar, query_str)
            cursor = QueryCursor(query)
        except Exception as exc:
            logger.warning(f"Failed to compile query for {language}: {exc}")
            return self._split_into_chunks(source_code.splitlines(), language, file_path)

        matches = cursor.matches(root)
        lines = source_code.splitlines()
        chunks: list[Chunk] = []

        # In tree-sitter 0.25+, matches returns list[tuple[int, dict[str, list[Node]]]]
        for _, match_dict in matches:
            node = None
            func_name = None

            if "name" in match_dict and match_dict["name"] and match_dict["name"][0].text:
                func_name = match_dict["name"][0].text.decode("utf-8")
            if "definition" in match_dict and match_dict["definition"]:
                node = match_dict["definition"][0]

            if not node:
                continue

            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1

            chunk_lines = lines[start_line - 1:end_line]
            chunk_code = "\n".join(chunk_lines)

            if len(chunk_code) > self.max_chunk_size * 2:
                continue

            chunks.append(self._make_chunk(
                code=chunk_code,
                language=language,
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                function_name=func_name,
            ))

        return chunks

    def _split_into_chunks(
        self, lines: list[str], language: str, file_path: str
    ) -> list[Chunk]:
        """Split source lines into size-limited chunks (fallback)."""
        chunks: list[Chunk] = []
        current_chunk_lines: list[str] = []
        start_line = 1

        for i, line in enumerate(lines, start=1):
            candidate = "\n".join(current_chunk_lines + [line])
            if len(candidate) > self.max_chunk_size and current_chunk_lines:
                end_line = i - 1
                chunk_code = "\n".join(current_chunk_lines)
                chunks.append(self._make_chunk(chunk_code, language, file_path, start_line, end_line))

                current_chunk_lines = [line]
                start_line = i
            else:
                current_chunk_lines.append(line)

        if current_chunk_lines:
            chunk_code = "\n".join(current_chunk_lines)
            chunks.append(self._make_chunk(chunk_code, language, file_path, start_line, len(lines)))

        return chunks

    @staticmethod
    def _make_chunk(
        code: str,
        language: str,
        file_path: str,
        line_start: int,
        line_end: int,
        function_name: Optional[str] = None,
    ) -> Chunk:
        """Create a ``Chunk`` with hash for deduplication."""
        chunk_hash = hashlib.sha256(f"{file_path}:{line_start}-{code}".encode()).hexdigest()[:12]
        return Chunk(
            code=code,
            language=language,
            file_path=file_path,
            function_name=function_name,
            line_start=line_start,
            line_end=line_end,
            chunk_hash=chunk_hash,
        )

    def scan_directory(self, directory: Path, recursive: bool = True) -> list[Chunk]:
        """Recursively scan a directory and return all parseable chunks."""
        glob_pattern = "**/*" if recursive else "*"
        all_chunks: list[Chunk] = []

        skip_dirs = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}

        for file_path in directory.glob(glob_pattern):
            if not file_path.is_file():
                continue
            if any(part in skip_dirs for part in file_path.parts):
                continue

            chunks = self.chunk_file(file_path)
            all_chunks.extend(chunks)

        logger.info(f"Scanned {directory}: {len(all_chunks)} total chunks")
        return all_chunks
