from pathlib import Path
from shutil import copy2, copytree, rmtree

SECTIONS = ("tutorials", "how-to", "reference", "explanation")
DOCS = Path(__file__).resolve().parents[1]
CONTENT = DOCS / "src" / "content" / "docs"
SOURCE = DOCS / "src"


def stage_content() -> None:
    if CONTENT.exists():
        rmtree(CONTENT)
    for section in SECTIONS:
        copytree(DOCS / section, CONTENT / section)
    copy2(SOURCE / "splash.md", CONTENT / "index.md")
    copy2(SOURCE / "404.md", CONTENT / "404.md")


if __name__ == "__main__":
    stage_content()
