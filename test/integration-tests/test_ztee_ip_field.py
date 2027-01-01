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


def test_ip_field_matches_the_full_column_name(tmp_path):
    """A column such as ipid must not satisfy the saddr/ip lookup."""
    result = run_ztee(tmp_path, "ipid,success\n1234,1\n")
    assert result.returncode != 0
    assert "Unable to find IP/SADDR field" in result.stderr
    assert result.stdout == ""


def test_exact_ip_column_is_preferred_over_prefix(tmp_path):
    result = run_ztee(tmp_path, "ipid,saddr,success\n1234,1.2.3.4,1\n")
    assert result.returncode == 0
    assert result.stdout.splitlines() == ["1.2.3.4"]


def test_success_field_matches_the_full_column_name(tmp_path):
    result = run_ztee(tmp_path, "successful,saddr\n0,1.2.3.4\n", "--success-only")
    assert result.returncode != 0
    assert "Could not find success field" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_ip_in_last_column(tmp_path, newline):
    """The line ending is not part of the last field."""
    rows = ["success,saddr", "1,1.2.3.4", "1,5.6.7.8", ""]
    result = run_ztee(tmp_path, newline.join(rows))
    assert result.returncode == 0
    assert result.stdout == "1.2.3.4\n5.6.7.8\n"


def test_success_in_last_column(tmp_path):
    result = run_ztee(
        tmp_path, "saddr,success\n1.2.3.4,true\n5.6.7.8,false\n", "--success-only"
    )
    assert result.returncode == 0
    assert result.stdout == "1.2.3.4\n"


def test_empty_first_column(tmp_path):
    """An empty first field still counts as a column."""
    result = run_ztee(tmp_path, "ttl,saddr,success\n,1.2.3.4,1\n")
    assert result.returncode == 0
    assert result.stdout == "1.2.3.4\n"
