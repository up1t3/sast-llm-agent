"""Quick scan test on AntiCRM repository."""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from src.parser.chunker import CodeChunker
from src.indexer.cross_file_index import CrossFileIndex


def main():
    target = Path("test-target")
    print(f"=== Scanning {target} ===\n")

    # Step 1: Parse & Chunk
    chunker = CodeChunker()
    chunks = chunker.scan_directory(target)
    print(f"[OK] Parsing complete: {len(chunks)} chunks generated")

    languages = {}
    for c in chunks:
        languages[c.language] = languages.get(c.language, 0) + 1
    print(f"    Languages: {languages}\n")

    # Step 2: Build Cross-File Index
    indexer = CrossFileIndex()
    indexer.index_directory(target)
    stats = indexer.stats()
    print(f"[OK] Indexing complete:")
    print(f"    Definitions indexed: {stats['total_definitions']}")
    print(f"    Unique names: {stats['unique_names']}")
    print(f"    Files processed: {stats['indexed_files']}\n")

    # Step 3: Summary
    print("=== Scan Summary ===")
    print(f"Total scannable chunks: {len(chunks)}")
    print(f"Cross-file index entries: {stats['total_definitions']}")
    print("\nNote: LLM scanning skipped (no LM Studio server available).")
    print("To run full scan, start LM Studio and use:")
    print('  python -m src.main --api http://localhost:1234/v1 --src ./test-target')


if __name__ == "__main__":
    main()