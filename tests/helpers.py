from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def read_control(filename: str) -> str:
    return (ROOT / "controls" / filename).read_text(encoding="utf-8")


def fenced_blocks(markdown: str, lang: str) -> list[str]:
    blocks = []
    inside = False
    current = []
    current_lang = None
    for line in markdown.splitlines(keepends=True):
        stripped = line.strip()
        if not inside:
            if stripped.startswith("```"):
                current_lang = stripped[3:].strip()
                current = []
                inside = True
        elif stripped == "```":
            if current_lang == lang:
                blocks.append("".join(current))
            inside = False
            current = []
            current_lang = None
        else:
            current.append(line)
    return blocks


def find_block(markdown: str, lang: str, marker: str) -> str:
    for block in fenced_blocks(markdown, lang):
        if marker in block:
            return block
    raise AssertionError(f"no {lang} code block containing {marker!r}")
