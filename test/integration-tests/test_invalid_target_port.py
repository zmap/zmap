import subprocess

import pytest

ZMAP = "../../src/zmap"


def run_zmap(*args):
    return subprocess.run([ZMAP, *args], capture_output=True, text=True)


@pytest.mark.parametrize("ports", ["abc", "80x", "abc-90", "80-abc"])
def test_invalid_target_port_is_rejected(ports):
    result = run_zmap("-p", ports, "--dryrun", "-q", "-n", "1", "-c", "0")
    assert result.returncode != 0
    assert "invalid target port specified" in result.stderr


def test_valid_target_ports_are_accepted():
    result = run_zmap("-p", "80,443,1000-1002", "--dryrun", "-q", "-n", "1", "-c", "0")
    assert result.returncode == 0
