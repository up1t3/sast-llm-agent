"""Cross-File Index — resolves imports and definitions across the codebase."""

import logging
import re
from pathlib import Path
from typing import Optional

from tree_sitter import Language, Parser, Query, QueryCursor

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Tree-sitter Configuration
# ──────────────────────────────────────────────

_GRAMMAR_CACHE: dict[str, Language] = {}


def _load_grammar(language_name: str) -> Optional[Language]:
    """Load tree-sitter grammar for a given language.
    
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
        return lang
    except ImportError:
        logger.warning(f"No tree-sitter grammar available for {language_name}")
        return None


# ──────────────────────────────────────────────
# AST Extraction Queries (per language)
# ──────────────────────────────────────────────

IMPORT_QUERIES: dict[str, str] = {
    "python": """
        (import (dotted_name) @module_name)
        (import_from (dotted_name) @module_name)
    """,
    "javascript": """
        (import_statement) @import
        (call_expression
            function: (identifier) @func
            arguments: (argument_list (string) @mod)
        ) @require
    """,
    "typescript": """
        (import_statement) @import
        (call_expression
            function: (identifier) @func
            arguments: (argument_list (string) @mod)
        ) @require
    """,
    "java": """
        (import_declaration) @import
    """,
}

DEFINITION_QUERIES: dict[str, str] = {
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
        (interface_declaration name: (identifier) @name) @definition
    """,
}

# ──────────────────────────────────────────────
# Regex Fallbacks
# ──────────────────────────────────────────────

IMPORT_PATTERNS: dict[str, list[re.Pattern]] = {
    "python": [
        re.compile(r"^import\s+([\w.]+)", re.MULTILINE),
        re.compile(r"^from\s+([\w.]+)\s+import\s+(.+)", re.MULTILINE),
    ],
    "javascript": [
        re.compile(r"import\s+\{?[\w,\s]+\}?\s+from\s+['\"]([^'\"]+)['\"]"),
        re.compile(r"require\(['\"]([^'\"]+)['\"]\)"),
    ],
    "typescript": [
        re.compile(r"import\s+\{?[\w,\s]+\}?\s+from\s+['\"]([^'\"]+)['\"]"),
    ],
    "java": [
        re.compile(r"^import\s+([\w.]+);", re.MULTILINE),
    ],
}

DEFINITION_PATTERNS: dict[str, list[re.Pattern]] = {
    "python": [
        re.compile(r"^def\s+(\w+)\s*\(", re.MULTILINE),
        re.compile(r"^class\s+(\w+)", re.MULTILINE),
    ],
    "javascript": [
        re.compile(r"(?:function|const|let|var)\s+(\w+)\s*(?:=)?\s*[\(=\{]"),
        re.compile(r"class\s+(\w+)"),
    ],
    "typescript": [
        re.compile(r"(?:function|const|let|var|export)\s+(\w+)\s*(?:=)?\s*[\(=\{]"),
        re.compile(r"class\s+(\w+)"),
    ],
    "java": [
        re.compile(r"(?:public|private|protected|\s)+\w+\s+(\w+)\s*\(", re.MULTILINE),
        re.compile(r"(?:class|interface)\s+(\w+)"),
    ],
}


# ──────────────────────────────────────────────
# Data Structures
# ──────────────────────────────────────────────

class Definition:
    """Represents a function/class definition found in source code."""

    __slots__ = ("name", "full_name", "file_path", "line_start", "line_end", "definition_type")

    def __init__(self, name: str, full_name: str, file_path: str, line_start: int, line_end: int, definition_type: str):
        self.name = name
        self.full_name = full_name
        self.file_path = file_path
        self.line_start = line_start
        self.line_end = line_end
        self.definition_type = definition_type

    def __repr__(self):
        return (
            f"Definition(name={self.name}, type={self.definition_type}, "
            f"file={self.file_path}:{self.line_start}-{self.line_end})"
        )


# ──────────────────────────────────────────────
# Index Implementation
# ──────────────────────────────────────────────

class CrossFileIndex:
    """Build a cross-file index of definitions and imports.

    Enables resolution of external dependencies during vulnerability analysis,
    ensuring the LLM has context about imported functions/classes.
    """

    def __init__(self):
        self._definitions: dict[str, list[Definition]] = {}  # full_name → [Definitions]
        self._name_to_full_name: dict[str, list[str]] = {}   # simple_name → [full_names]
        self._imports: dict[str, list[str]] = {}             # file_path → [imported_modules]
        self._file_languages: dict[str, str] = {}            # file_path → language

    @property
    def definition_count(self) -> int:
        """Total number of indexed definitions."""
        return sum(len(v) for v in self._definitions.values())

    @property
    def file_count(self) -> int:
        """Number of files with tracked imports."""
        return len(self._imports)

    # ──────────────────────────────────────────────
    # Indexing API
    # ──────────────────────────────────────────────

    def index_directory(self, directory: Path, recursive: bool = True) -> None:
        """Scan a directory and build the cross-file index.

        Args:
            directory: Root directory to scan.
            recursive: Whether to descend into subdirectories.
        """
        glob_pattern = "**/*" if recursive else "*"
        skip_dirs = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}

        for file_path in directory.glob(glob_pattern):
            if not file_path.is_file():
                continue
            if any(part in skip_dirs for part in file_path.parts):
                continue

            self._index_file(file_path)

        logger.info(
            f"Index built: {self.definition_count} definitions across "
            f"{len(self._file_languages)} files"
        )

    def _index_file(self, file_path: Path) -> None:
        """Index a single file for imports and definitions."""
        language = self._detect_language(file_path)
        if not language:
            return

        try:
            source_code = file_path.read_text(encoding="utf-8")
            source_bytes = bytes(source_code, "utf-8")
        except UnicodeDecodeError:
            return

        fp_str = str(file_path)
        self._file_languages[fp_str] = language

        # 1. Extract imports
        imports_found: list[str] = []
        patterns = IMPORT_PATTERNS.get(language, [])
        for pattern in patterns:
            matches = pattern.findall(source_code)
            for m in matches:
                if isinstance(m, tuple):
                    imports_found.extend(str(item).strip() for item in m if item)
                else:
                    imports_found.append(str(m).strip())

        # 2. Extract definitions
        found_definitions: list[Definition] = []
        grammar = _load_grammar(language)
        
        if grammar:
            query_str = DEFINITION_QUERIES.get(language)
            if query_str:
                try:
                    query = Query(grammar, query_str)
                    cursor = QueryCursor(query)
                    parser = Parser(grammar)
                    tree = parser.parse(source_bytes)
                    matches = cursor.matches(tree.root_node)
                    
                    # In tree-sitter 0.25+, matches returns list[tuple[int, dict[str, list[Node]]]]
                    for _, match_dict in matches:
                        name = None
                        node = None
                        
                        if "name" in match_dict and match_dict["name"] and match_dict["name"][0].text:
                            name = match_dict["name"][0].text.decode("utf-8")
                        if "definition" in match_dict and match_dict["definition"]:
                            node = match_dict["definition"][0]
                        
                        if name and node:
                            start_line = node.start_point[0] + 1
                            end_line = node.end_point[0] + 1
                            
                            # Improved type detection via AST parentage
                            def_type = "function"
                            parent = node.parent
                            while parent:
                                if parent.type in ("class_definition", "class_declaration", "class"):
                                    def_type = "class"
                                    break
                                if parent.type in ("method_definition", "method_declaration"):
                                    def_type = "function"
                                    break
                                parent = parent.parent
                            
                            # For simplicity in this version, full_name is just name
                            full_name = name 
                            found_definitions.append(Definition(name, full_name, fp_str, start_line, end_line, def_type))
                except Exception as e:
                    logger.debug(f"AST definition query failed: {e}")

        # Fallback/Enrichment with Regex
        if not found_definitions:
            def_patterns = DEFINITION_PATTERNS.get(language, [])
            lines = source_code.splitlines()
            for pattern in def_patterns:
                for i, line in enumerate(lines, start=1):
                    match = pattern.search(line)
                    if match:
                        name = match.group(1)
                        is_class = any(kw in line.lower() for kw in ("class ", "interface "))
                        def_type = "class" if is_class else "function"
                        found_definitions.append(Definition(name, name, fp_str, i, i, def_type))

        # Add to definitions
        for df in found_definitions:
            self._definitions.setdefault(df.name, []).append(df)
            # Track full name mapping
            self._name_to_full_name.setdefault(df.name, []).append(df.full_name)

        # Ensure we also track the imports we found
        self._imports[fp_str] = list(set(imports_found))

    # ──────────────────────────────────────────────
    # Query API
    # ──────────────────────────────────────────────

    def resolve(self, name: str) -> list[Definition]:
        """Look up a definition by name."""
        return self._definitions.get(name, [])

    def get_imports_for_file(self, file_path: str) -> list[str]:
        """Get all imports declared in a specific file."""
        return self._imports.get(file_path, [])

    def get_context_for_definition(self, name: str) -> Optional[str]:
        """Retrieve the first few lines around a definition for context injection."""
        definitions = self.resolve(name)
        if not definitions:
            return None

        defn = definitions[0]
        try:
            source = Path(defn.file_path).read_text(encoding="utf-8")
            lines = source.splitlines()
            start = max(0, defn.line_start - 4)
            end = min(len(lines), defn.line_end + 2)
            return "\n".join(lines[start:end])
        except (FileNotFoundError, UnicodeDecodeError):
            return None

    # ──────────────────────────────────────────────
    # Internal Helpers
    # ──────────────────────────────────────────────

    @staticmethod
    def _detect_language(file_path: Path) -> Optional[str]:
        """Detect language from file extension."""
        ext = file_path.suffix.lower()
        mapping = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".java": "java",
        }
        return mapping.get(ext)

    def stats(self) -> dict:
        """Return index statistics."""
        return {
            "total_definitions": self.definition_count,
            "unique_names": len(self._definitions),
            "indexed_files": len(self._file_languages),
            "languages": list(set(self._file_languages.values())),
        }

def tree_sitter_parser_with_grammar(language: Language, source_code: str) -> Parser:
    """Helper to create a parser with a specific language."""
    return Parser(language)
