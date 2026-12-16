import json
import subprocess

import pytest

ZMAP = "../../src/zmap"


def run_zmap(tmp_path, module, probe_args, bandwidth="10M", threads=1, probes=1):
    metadata_file = tmp_path / "metadata.json"
    result = subprocess.run(
        [
            ZMAP, "--dryrun", "--interface=lo",
            "--source-ip=192.0.2.1", "--source-mac=02:00:00:00:00:01",
            "--gateway-mac=02:00:00:00:00:02", "--blocklist-file=/dev/null",
            "--max-targets=1", "--cooldown-time=0", "--seed=7", "-p", "53",
            "--probe-module", module, "--probe-args", probe_args,
            "--bandwidth", bandwidth, "--sender-threads", str(threads),
            "--probes", str(probes),
            "--metadata-file", str(metadata_file), "198.51.100.1",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    with open(metadata_file) as f:
        return json.load(f)


@pytest.mark.parametrize("probes", [1, 3])
@pytest.mark.parametrize(
    "module,probe_args,payload_length,wire_bytes",
    [
        ("udp", "file", 1, 84),
        ("udp", "file", 512, 578),
        ("udp", "template", 512, 578),
        ("tcp_synscan", "windows", 0, 90),
        ("tcp_synscan", "bsd", 0, 102),
    ],
)
def test_bandwidth_uses_initialized_probe_size(
    tmp_path, module, probe_args, payload_length, wire_bytes, probes
):
    if module == "udp":
        probe_file = tmp_path / "probe"
        if probe_args == "template":
            probe_file.write_bytes(f"${{RAND_BYTE={payload_length}}}".encode())
        else:
            probe_file.write_bytes(b"X" * payload_length)
        probe_args = f"{probe_args}:{probe_file}"

    metadata = run_zmap(tmp_path, module, probe_args, probes=probes)
    assert metadata["rate"] == 10_000_000 // (wire_bytes * 8)
    assert metadata["packets_sent"] == probes
    assert metadata["targets_scanned"] == 1


@pytest.mark.parametrize("probes", [1, 3])
def test_bandwidth_adjusts_senders_before_iterator_initialization(tmp_path, probes):
    probe_file = tmp_path / "probe"
    probe_file.write_bytes(b"X" * 512)
    metadata = run_zmap(
        tmp_path, "udp", f"file:{probe_file}", bandwidth="67200", threads=8,
        probes=probes,
    )
    assert metadata["rate"] == 67200 // (578 * 8)
    assert metadata["senders"] == 1
    assert metadata["packets_sent"] == probes
    assert metadata["targets_scanned"] == 1
