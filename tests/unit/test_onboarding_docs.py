"""Small checks for public onboarding claims; not a general Markdown lint framework."""

import re
from pathlib import Path


def test_onboarding_and_privacy_contract():
    root = Path(__file__).resolve().parents[2]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert readme.index("## Installation") < readme.index("## Quick Start")
    assert readme.index("## Quick Start") < readme.index("## Capability reference")
    for fact in ("SAFE is the default", "Python >=3.13", "qwen3:8b", "127.0.0.1:11434"):
        assert fact in readme
    assert "AI is optional" in readme
    assert "completed scan exits 0" in readme
    assert not re.search(r"\bPhase\s+\d+", readme)
    installation = readme.split("## Installation", 1)[1].split("## Quick Start", 1)[0]
    assert "\npip install gqlsleuth\n" in installation
    assert "pip install --upgrade gqlsleuth" in installation
    shell_blocks = re.findall(r"^```[^\n]*\n(.*?)^```", installation, re.M | re.S)
    assert any("pip install gqlsleuth\n" in block for block in shell_blocks)
    assert all("pip install --upgrade gqlsleuth" not in block for block in shell_blocks)
    agents = (root / "AGENTS.md").read_text(encoding="utf-8")
    assert "Do not introduce a generic redaction subsystem" in agents
    assert "Sensitive headers must be redacted" not in agents
    assert "silently sanitize canonical Evidence" in agents


def test_readme_links_and_demo_work_outside_the_repository():
    root = Path(__file__).resolve().parents[2]
    readme = (root / "README.md").read_text(encoding="utf-8")
    destinations = set(re.findall(r"\]\(([^)\s]+)\)", readme))
    assert all(url.startswith(("https://", "#")) for url in destinations)

    github = "https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/"
    for relative in (
        "SECURITY.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "docs/ARCHITECTURE.md",
        "docs/RELEASING.md",
        "docs/USER_GUIDE.md",
        "examples/README.md",
    ):
        assert github + relative in destinations
        assert (root / relative).is_file()
    assert github + "docs/USER_GUIDE.md#capability-reference" in destinations

    demo = "https://raw.githubusercontent.com/Tomas-Ortiz/gqlsleuth/main/assets/gqlsleuth-demo.gif"
    images = re.findall(r"!\[[^\]]*\]\(([^)\s]+)\)", readme)
    assert demo in images
