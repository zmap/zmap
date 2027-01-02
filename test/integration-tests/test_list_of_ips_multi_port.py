import pytest

import utils
import zmap_wrapper


@pytest.mark.parametrize("threads", [1, 2])
def test_list_of_ips_scans_every_ip_and_port_once(tmp_path, threads):
    """
    scan several ports of a list of IPs and ensure each (IP, port) is scanned exactly once
    """
    ips = [f"1.2.{i}.{i}" for i in range(1, 17)]
    ports = ["22", "80", "443", "8080"]
    list_file = tmp_path / "ips.txt"
    list_file.write_text("\n".join(ips) + "\n")

    t = zmap_wrapper.Wrapper(port=",".join(ports), subnet="1.2.0.0/16", threads=threads, seed=7,
                             list_of_ips_file=str(list_file))
    packets = utils.bounded_runtime_test(t)

    actual = sorted((packet["ip"]["daddr"], packet["tcp"]["dest"]) for packet in packets)
    assert actual == sorted((ip, port) for ip in ips for port in ports)
