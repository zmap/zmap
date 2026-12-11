import csv
import subprocess

ZMAP = "../../src/zmap"


def run_zmap_with_status_file(tmp_path):
    """Run a short --fast-dryrun scan and return its status-updates rows."""
    status_file = tmp_path / "status.csv"
    result = subprocess.run(
        [
            ZMAP, "-p", "80", "--fast-dryrun", "--iplayer", "-i", "lo",
            "-n", "100", "-r", "500", "-c", "1", "--seed", "7",
            "--status-updates-file", str(status_file),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    with open(status_file, newline="") as f:
        return list(csv.reader(f))


def test_status_updates_row_matches_header(tmp_path):
    """A status update names exactly one value per column of the header."""
    rows = run_zmap_with_status_file(tmp_path)
    assert len(rows) > 1, "expected a header and at least one status update"
    header, updates = rows[0], rows[1:]
    for update in updates:
        assert len(update) == len(header), (len(header), len(update), update)
        # no statistic may be blank, e.g. sendto-fail-last-one-sec used to be
        for name, value in zip(header, update):
            if name != "real-time":
                assert value != "", (name, update)
