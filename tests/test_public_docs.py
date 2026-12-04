import re
import shutil
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
QUICKSTART = re.compile(
    r"^[ \t]*```(?:sh|bash)\n[ \t]*haris --help\n[ \t]*```"
    r".*?^[ \t]*```text\n(.+?)\n[ \t]*```",
    re.DOTALL | re.MULTILINE,
)


@pytest.fixture(scope="module")
def cli_help() -> str:
    cli = shutil.which("haris", path=str(Path(sys.executable).parent))
    assert cli, "HARIS must be installed in the test environment"
    return subprocess.run(
        [cli, "--help"], check=True, capture_output=True, text=True
    ).stdout


def test_quickstart_matches_cli_output(cli_help: str) -> None:
    readme = (ROOT / "README.md").read_text()
    _, begin, marked = readme.partition("<!--quick-start-begin-->")
    quickstart_body, end, _ = marked.partition("<!--quick-start-end-->")
    assert begin and end
    snippets = (
        quickstart_body,
        (DOCS / "tutorials" / "first-look.md").read_text(),
    )
    for snippet in snippets:
        quickstart = QUICKSTART.search(snippet)
        assert quickstart, "missing no-target command and expected output"
        assert dedent(quickstart[1]) in cli_help


def test_cli_reference_options_exist(cli_help: str) -> None:
    reference = (DOCS / "reference" / "cli.md").read_text()
    options = {
        option
        for inline_code in re.findall(r"`([^`\n]+)`", reference)
        for option in re.findall(r"--[a-z][a-z-]+\b", inline_code)
    }
    assert options
    supported = set(re.findall(r"(?m)^[ \t]+(?:-h,\s+)?(--[a-z][a-z-]+)\b", cli_help))
    assert options <= supported


def test_public_docs_replace_flat_pages() -> None:
    assert not list(DOCS.glob("*.md"))
    assert not (ROOT / "mkdocs.yml").exists()
    for section in ("tutorials", "how-to", "reference", "explanation"):
        assert list((DOCS / section).glob("*.md")), section


def test_docs_workflow_checks_before_deploying() -> None:
    workflow = yaml.load(
        (ROOT / ".github" / "workflows" / "docs.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    assert "docs/**" in workflow["on"]["pull_request"]["paths"]
    assert "main" in workflow["on"]["push"]["branches"]
    build = workflow["jobs"]["build"]
    assert any("run check" in step.get("run", "") for step in build["steps"])
    deploy = workflow["jobs"]["deploy"]
    assert deploy["needs"] in ("build", ["build"])
    assert deploy["if"].strip().removeprefix("${{").removesuffix("}}").strip() == (
        "github.ref == 'refs/heads/main' && github.event_name != 'pull_request'"
    )
