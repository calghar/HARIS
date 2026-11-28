from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class TestImageScanFixes:
    def test_runtime_stage_upgrades_zlib_and_removes_base_pip(self) -> None:
        text = (ROOT / "Dockerfile").read_text()
        runtime = text.split(" AS runtime\n", 1)[1].split("FROM runtime AS ", 1)[0]
        assert "zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1" in runtime
        assert "libzstd1=1.5.7+dfsg-1+deb13u1" in runtime
        assert "/usr/local/lib/python3.13/site-packages/pip" in runtime

    def test_trivy_ignore_is_limited_to_nuclei_and_filelock(self) -> None:
        allowed = (
            ["usr/local/bin/nuclei"],
            [
                "app/.venv/lib/python3.13/site-packages/filelock-3.32.7.dist-info/METADATA"
            ],
        )
        ignore = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text())
        assert ignore["vulnerabilities"]
        for entry in ignore["vulnerabilities"]:
            assert entry["paths"] in allowed, entry["id"]
            assert entry["expired_at"], entry["id"]
        assert "secrets" not in ignore
        workflow = (ROOT / ".github/workflows/security.yml").read_text()
        assert "trivyignores: .trivyignore.yaml" in workflow
        assert "severity: HIGH,CRITICAL" in workflow
        assert "codeql-action/analyze" not in workflow
