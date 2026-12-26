import subprocess

ZMAP = "../../src/zmap"


def run_zmap(*args):
    return subprocess.run([ZMAP, *args], capture_output=True, text=True)


def test_probes_above_default_source_port_range_is_rejected():
    result = run_zmap("-p", "80", "-P", "28234", "--dryrun", "-q", "-n", "1", "-i", "lo", "--iplayer")
    assert result.returncode != 0
    assert "must be smaller than the size of the source port range (32768-61000, size: 28233)" in result.stderr


def test_probes_within_default_source_port_range_are_accepted():
    result = run_zmap("-p", "80", "-P", "28233", "--dryrun", "-q", "-n", "1", "-i", "lo", "--iplayer")
    assert result.returncode == 0, result.stderr


def test_explicit_source_port_range_is_still_checked():
    result = run_zmap(
        "-p", "80", "-P", "20", "--source-port", "40000-40009", "--dryrun", "-q", "-n", "1",
        "-i", "lo", "--iplayer",
    )
    assert result.returncode != 0
    assert "must be smaller than the size of the source port range (40000-40009, size: 10)" in result.stderr
