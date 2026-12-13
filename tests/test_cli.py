"""Tests: Phase 08 CLI. Network is mocked throughout."""
import io
import json

import pytest

import main as cli
from app.scanner import ScanError
from .test_reports import sample_result


@pytest.fixture()
def fake_scan(monkeypatch):
    calls = []

    def _scan(url, timeout=10, **kwargs):
        calls.append((url, timeout))
        result = sample_result()
        result["target_url"] = url
        return result

    monkeypatch.setattr(cli, "scan_url", _scan)
    return calls


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--url", "--format", "--output", "--quiet",
                 "--verbose", "--no-color", "--serve", "--timeout"):
        assert flag in out
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert "4.0.4" in capsys.readouterr().out


def test_positional_and_url_option(fake_scan, capsys):
    assert cli.main(["https://example.com", "--quiet"]) == 0
    assert cli.main(["--url", "https://example.com", "--quiet"]) == 0
    assert len(fake_scan) == 2


def test_conflicting_urls_exit_2(fake_scan):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["https://a.example", "--url", "https://b.example"])
    assert excinfo.value.code == 2


def test_json_stdout_purity(fake_scan, capsys):
    assert cli.main(["https://example.com", "--json"]) == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)  # must parse as pure JSON
    assert data["score"] == 100
    assert "DARK" not in captured.out.split("{")[0]
    assert "\x1b[" not in captured.out


def test_format_json_stdout_purity(fake_scan, capsys):
    assert cli.main(
        ["https://example.com", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["grade"] == "A+"


@pytest.mark.parametrize("fmt", ["html", "txt", "pdf", "json"])
def test_format_output_file(fake_scan, tmp_path, fmt):
    path = tmp_path / "nested" / f"report.{fmt}"
    assert cli.main(["https://example.com", "--format", fmt,
                     "--output", str(path), "--quiet"]) == 0
    assert path.exists() and path.stat().st_size > 100
    if fmt == "json":
        assert json.loads(path.read_text())["score"] == 100
    if fmt == "pdf":
        assert path.read_bytes()[:5] == b"%PDF-"


def test_output_extension_infers_format(fake_scan, tmp_path):
    path = tmp_path / "r.txt"
    assert cli.main(["https://example.com", "--output", str(path),
                     "--quiet"]) == 0
    assert "Security score" in path.read_text()


def test_existing_output_not_overwritten(fake_scan, tmp_path, capsys):
    path = tmp_path / "report.txt"
    path.write_text("original")
    code = cli.main(["https://example.com", "--format", "txt",
                     "--output", str(path), "--quiet"])
    assert code == 5
    assert path.read_text() == "original"
    code = cli.main(["https://example.com", "--format", "txt",
                     "--output", str(path), "--quiet", "--force"])
    assert code == 0
    assert "Security score" in path.read_text()


def test_output_is_directory_exit_5(fake_scan, tmp_path):
    code = cli.main(["https://example.com", "--format", "txt",
                     "--output", str(tmp_path), "--quiet", "--force"])
    assert code == 5


@pytest.mark.parametrize("argv", [
    ["https://example.com", "--timeout", "0"],
    ["https://example.com", "--timeout", "-5"],
    ["https://example.com", "--timeout", "nan"],
    ["https://example.com", "--timeout", "inf"],
    ["https://example.com", "--timeout", "999"],
    ["https://example.com", "--format", "xml"],
    ["--serve", "--port", "0"],
    ["--serve", "--port", "70000"],
    ["--serve", "--port", "abc"],
    ["--serve", "--host", "bad host!"],
    ["https://example.com", "--quiet", "--verbose"],
    ["https://example.com", "--format", "html", "--txt"],
    ["--serve", "https://example.com"],
])
def test_invalid_arguments_exit_2(fake_scan, argv):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    assert excinfo.value.code == 2


def test_timeout_passed_through(fake_scan):
    assert cli.main(["https://example.com", "--timeout", "25",
                     "--quiet"]) == 0
    assert fake_scan[0][1] == 25.0


def test_scan_failure_exit_codes(monkeypatch, capsys):
    def blocked(url, **kwargs):
        raise ScanError("blocked", code="blocked_destination")

    monkeypatch.setattr(cli, "scan_url", blocked)
    assert cli.main(["http://127.0.0.1/", "--quiet"]) == 3

    def dns_fail(url, **kwargs):
        raise ScanError("dns", code="dns_failure")

    monkeypatch.setattr(cli, "scan_url", dns_fail)
    assert cli.main(["https://example.com", "--quiet"]) == 4
    assert "Scan failed" in capsys.readouterr().err


def test_unexpected_error_exit_1(monkeypatch):
    def boom(url, **kwargs):
        raise RuntimeError("secret")

    monkeypatch.setattr(cli, "scan_url", boom)
    assert cli.main(["https://example.com", "--quiet"]) == 1


def test_quiet_and_verbose(fake_scan, capsys):
    assert cli.main(["https://example.com", "--quiet"]) == 0
    out = capsys.readouterr().out
    assert "████" not in out
    assert cli.main(["https://example.com", "--verbose"]) == 0
    captured = capsys.readouterr()
    assert "Scanning https://example.com" in captured.err
    assert "Security score" in captured.out


def test_no_color_and_no_color_env(fake_scan, capsys, monkeypatch):
    class FakeTTY(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdout", FakeTTY())
    assert cli.main(["https://example.com"]) == 0
    assert "\x1b[" in sys_stdout_value(monkeypatch)
    monkeypatch.setattr("sys.stdout", FakeTTY())
    assert cli.main(["https://example.com", "--no-color"]) == 0
    assert "\x1b[" not in sys_stdout_value(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr("sys.stdout", FakeTTY())
    assert cli.main(["https://example.com"]) == 0
    assert "\x1b[" not in sys_stdout_value(monkeypatch)


def sys_stdout_value(monkeypatch):
    import sys
    return sys.stdout.getvalue()


def test_legacy_flags_still_work(fake_scan, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["https://example.com", "--html", "--txt",
                     "--quiet"]) == 0
    assert (tmp_path / "headers-report.html").exists()
    assert (tmp_path / "headers-report.txt").exists()


def test_report_generation_failure_exit_5(fake_scan, tmp_path,
                                          monkeypatch):
    def bad_generator(result):
        raise RuntimeError("pdf broke")

    monkeypatch.setitem(cli._GENERATORS, "pdf", bad_generator)
    code = cli.main(["https://example.com", "--format", "pdf",
                     "--output", str(tmp_path / "r.pdf"), "--quiet"])
    assert code == 5
    assert not (tmp_path / "r.pdf").exists()
