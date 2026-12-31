import subprocess

ZITERATE = "../../src/ziterate"


def run_ziterate(*args):
    return subprocess.run(
        [ZITERATE, "--disable-syslog", "--seed=1", *args, "10.0.0.0/24"],
        capture_output=True,
        text=True,
    )


def test_max_targets():
    """--max-targets caps the number of generated IPs."""
    result = run_ziterate("--max-targets=5")
    assert result.returncode == 0, result.stderr
    assert len(set(result.stdout.splitlines())) == 5


def test_max_targets_multi_port():
    """With several ports, --max-targets counts IP and port pairs."""
    result = run_ziterate("--max-targets=5", "-p", "80,443")
    assert result.returncode == 0, result.stderr
    assert len(set(result.stdout.splitlines())) == 5


def test_max_targets_exceeds_32_bits():
    """A cap over 2^32 isn't truncated: 2^32 + 5 must not act as a cap of 5."""
    result = run_ziterate("--max-targets=4294967301", "-p", "80,443")
    assert result.returncode == 0, result.stderr
    assert len(set(result.stdout.splitlines())) == 512
