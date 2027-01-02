import json
import subprocess

import pytest

ZMAP = "../../src/zmap"


@pytest.mark.parametrize("rate,senders", [(0, 4), (1_000_000, 4), (100, 1)])
def test_senders_for_rate(tmp_path, rate, senders):
    """
    --rate=0 is full line rate, so it must keep the sender threads that were asked for
    """
    metadata_file = tmp_path / "metadata.json"
    result = subprocess.run(
        [
            ZMAP, "--dryrun", "--interface=lo",
            "--source-ip=192.0.2.1", "--source-mac=02:00:00:00:00:01",
            "--gateway-mac=02:00:00:00:00:02", "--blocklist-file=/dev/null",
            "--cooldown-time=0", "--seed=7", "-p", "80",
            "--rate", str(rate), "--sender-threads=4",
            "--metadata-file", str(metadata_file), "198.51.100.0/28",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    metadata = json.loads(metadata_file.read_text())
    assert metadata["senders"] == senders
    assert metadata["packets_sent"] == 16
