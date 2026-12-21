from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

RELEASE_REVISION = "b7643ca3a4095823c9a1d9714a71dcf5657e3e1d"
RELEASE_ARCHIVE_SHA256 = (
    "21db08eea8b39428e41d4f4bc86756c34d37c307b92107cf2f6173e5429ef227"
)
RELEASE_SPEC = (
    "denali-ai-security[sensor] @ "
    f"https://github.com/transilienceai/denali/archive/{RELEASE_REVISION}.zip"
    f"#sha256={RELEASE_ARCHIVE_SHA256}"
)


@pytest.mark.skipif(
    os.environ.get("DENALI_VERIFY_AGENT_BEACON_DISTRIBUTION") != "1",
    reason="set DENALI_VERIFY_AGENT_BEACON_DISTRIBUTION=1 for the networked release gate",
)
def test_pinned_agent_beacon_distribution_installs_in_a_clean_environment() -> None:
    with tempfile.TemporaryDirectory(prefix="denali-agent-beacon-install-") as directory:
        environment = Path(directory) / "venv"
        subprocess.run(
            [sys.executable, "-m", "venv", str(environment)],
            check=True,
            capture_output=True,
            text=True,
        )
        executable_directory = environment / ("Scripts" if os.name == "nt" else "bin")
        python = executable_directory / ("python.exe" if os.name == "nt" else "python")
        sender = executable_directory / (
            "denali-agent-beacon-sender.exe"
            if os.name == "nt"
            else "denali-agent-beacon-sender"
        )
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                RELEASE_SPEC,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        help_result = subprocess.run(
            [str(sender), "--help"],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "denali-agent-beacon-sender" in help_result.stdout

        direct_url = subprocess.run(
            [
                str(python),
                "-c",
                (
                    "import importlib.metadata as m; "
                    "d=m.distribution('denali-ai-security'); "
                    "print(d.version); print(d.read_text('direct_url.json'))"
                ),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        assert direct_url[0] == "0.1.0"
        source = json.loads("\n".join(direct_url[1:]))
        assert source["url"].endswith(f"/{RELEASE_REVISION}.zip")
        assert source["archive_info"]["hash"] == f"sha256={RELEASE_ARCHIVE_SHA256}"
