from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class TestImageScanFixes:
    def test_runtime_stage_upgrades_zlib_and_removes_base_pip(self) -> None:
        text = (ROOT / "Dockerfile").read_text()
        runtime = text.split(" AS runtime\n", 1)[1].split("FROM runtime AS ", 1)[0]
        assert "zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1" in runtime
        assert "libzstd1=1.5.7+dfsg-1+deb13u1" in runtime
        assert "libssl3t64=3.5.10-1~deb13u1" in runtime
        assert "openssl=3.5.10-1~deb13u1" in runtime
        assert "openssl-provider-legacy=3.5.10-1~deb13u1" in runtime
        assert "/usr/local/lib/python3.15/site-packages/pip" in runtime
        assert "pip3.15" in runtime

    def test_trivy_ignore_is_limited_to_nuclei(self) -> None:
        ignore = yaml.safe_load((ROOT / ".trivyignore.yaml").read_text())
        assert ignore["vulnerabilities"]
        for entry in ignore["vulnerabilities"]:
            assert entry["paths"] == ["usr/local/bin/nuclei"], entry["id"]
            assert entry["expired_at"], entry["id"]
        assert "secrets" not in ignore
        workflow = (ROOT / ".github/workflows/security.yml").read_text()
        assert "trivyignores: .trivyignore.yaml" in workflow
        assert "severity: HIGH,CRITICAL" in workflow
        assert "codeql-action/analyze" not in workflow

    def test_python_315_build_keeps_bench_tools_on_313(self) -> None:
        text = (ROOT / "Dockerfile").read_text()
        build = text.split(" AS tools\n", 1)[0]
        assert "gcc libc6-dev" in build
        assert "PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1" in build
        tools = text.split(" AS tools\n", 1)[1].split(" AS runtime\n", 1)[0]
        assert "uv python install 3.13.9" in tools
        bench = text.split("FROM runtime AS bench\n", 1)[1]
        assert "COPY --from=tools /opt/python /opt/python" in bench
