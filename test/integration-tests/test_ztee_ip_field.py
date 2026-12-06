import subprocess

import pytest

ZTEE = "../../src/ztee"


def run_ztee(tmp_path, stdin, *args):
    output_file = tmp_path / "output.csv"
    return subprocess.run(
        [ZTEE, str(output_file), *args],
        input=stdin,
        capture_output=True,
        text=True,
    )


def test_missing_ip_column_is_rejected(tmp_path):
    """A CSV with no saddr/ip column cannot be filtered down to IPs."""
    result = run_ztee(tmp_path, "a,b\n1,2\n")
    assert result.returncode != 0
    assert "Unable to find IP/SADDR field" in result.stderr
    assert result.stdout == ""


def test_headerless_input_is_rejected(tmp_path):
    """zmap --no-header-row leaves the first data row in the header position."""
    result = run_ztee(tmp_path, "1.2.3.4,1\n5.6.7.8,1\n")
    assert result.returncode != 0
    assert "Unable to find IP/SADDR field" in result.stderr
    assert result.stdout == ""


def test_row_without_ip_is_skipped(tmp_path):
    """A truncated row has no IP field to print, but the row is still stored."""
    result = run_ztee(tmp_path, "success,saddr\ntrue\n")
    assert result.returncode == 0
    assert result.stdout == ""
    assert (tmp_path / "output.csv").read_text() == "success,saddr\ntrue\n"


def test_ips_are_printed(tmp_path):
    result = run_ztee(tmp_path, "saddr,success\n1.2.3.4,1\n5.6.7.8,1\n")
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["1.2.3.4", "5.6.7.8"]
    assert (
        tmp_path / "output.csv"
    ).read_text() == "saddr,success\n1.2.3.4,1\n5.6.7.8,1\n"


@pytest.mark.parametrize("csv_input", ["saddr,other\n1.2.3.4,1\n", "ip,other\n1.2.3.4,1\n"])
def test_success_only_rejects_csv_without_success_column(tmp_path, csv_input):
    """The sibling field lookup already reports its own missing column."""
    result = run_ztee(tmp_path, csv_input, "--success-only")
    assert result.returncode != 0
    assert "Could not find success field" in result.stderr
