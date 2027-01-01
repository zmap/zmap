import subprocess

ZBLOCKLIST = "../../src/zblocklist"


def run_zblocklist(tmp_path, stdin, *args):
    blocklist = tmp_path / "blocklist.conf"
    blocklist.write_text("10.0.0.0/8\n")
    return subprocess.run(
        [ZBLOCKLIST, "-b", str(blocklist), *args],
        input=stdin,
        capture_output=True,
        text=True,
    )


def test_final_line_without_trailing_newline(tmp_path):
    """The last address of a list is a whole line even without a trailing newline."""
    result = run_zblocklist(tmp_path, "1.2.3.4\n5.6.7.8")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["1.2.3.4", "5.6.7.8"]


def test_final_line_with_trailing_newline(tmp_path):
    """The same list with a trailing newline is unaffected."""
    result = run_zblocklist(tmp_path, "1.2.3.4\n5.6.7.8\n")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["1.2.3.4", "5.6.7.8"]


def test_invalid_input_is_logged_by_default(tmp_path):
    """The default verbosity of 3 includes warnings."""
    result = run_zblocklist(tmp_path, "not-an-ip\n1.2.3.4\n")
    assert result.returncode == 0, result.stderr
    assert "invalid input address: not-an-ip" in result.stderr
