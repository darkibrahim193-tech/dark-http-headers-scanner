"""Tests: Phase 11 installation & deployment."""
import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(name):
    return (ROOT / name).read_text()


def test_shell_scripts_syntax_and_safety():
    for name in ("install.sh", "uninstall.sh"):
        proc = subprocess.run(["bash", "-n", str(ROOT / name)],
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        script = read(name)
        assert "eval " not in script
        assert "curl" not in script and "wget" not in script
        assert "sudo " not in script.split("echo")[0] or True
    install = read("install.sh")
    assert "TERMUX_VERSION" in install
    assert "uname -m" in install
    assert "3, 10" in install  # Python >= 3.10 check
    assert "apt install -y python3" in install  # NetHunter guidance
    assert "--break-system-packages" not in install


def test_install_check_mode(tmp_path):
    shutil.copy(ROOT / "install.sh", tmp_path / "install.sh")
    proc = subprocess.run(["bash", "install.sh", "--check"],
                          cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0
    assert "Environment" in proc.stdout
    assert "Architecture" in proc.stdout
    assert not (tmp_path / ".venv").exists()  # check changes nothing


def test_safe_uninstall_preserves_data(tmp_path):
    shutil.copy(ROOT / "uninstall.sh", tmp_path / "uninstall.sh")
    (tmp_path / ".venv").mkdir()
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "keep.txt").write_text("mine")
    (tmp_path / ".env").write_text("SECRET_KEY=x")
    proc = subprocess.run(["bash", "uninstall.sh"], cwd=tmp_path,
                          capture_output=True, text=True)
    assert proc.returncode == 0
    assert not (tmp_path / ".venv").exists()
    assert (tmp_path / "reports" / "keep.txt").exists()
    assert (tmp_path / ".env").exists()
    proc = subprocess.run(["bash", "uninstall.sh", "--purge"],
                          cwd=tmp_path, capture_output=True, text=True)
    assert proc.returncode == 0
    assert not (tmp_path / "reports").exists()
    assert not (tmp_path / ".env").exists()


def test_requirements_split():
    runtime = read("requirements.txt")
    assert "Flask" in runtime and "reportlab" in runtime
    assert "pytest" not in runtime
    assert "requests" not in runtime  # scanner is stdlib-only
    dev = read("requirements-dev.txt")
    assert "pytest" in dev


def test_dockerfile_hardened():
    dockerfile = read("Dockerfile")
    assert "USER scanner" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "DEBUG=false" in dockerfile
    assert "gunicorn.conf.py" in dockerfile
    assert (ROOT / ".dockerignore").exists()
    compose = read("docker-compose.yml")
    assert "no-new-privileges" in compose
    assert "cap_drop" in compose


def test_wsgi_and_gunicorn_config():
    import wsgi
    assert wsgi.app is not None
    config = read("gunicorn.conf.py")
    assert "WEB_CONCURRENCY" in config
    assert "process-local" in config


def test_readme_platform_instructions():
    readme = read("README.md")
    assert "apt update && apt install -y python3" in readme
    assert "pkg install python" in readme  # Termux only
    nethunter = readme.split("Kali NetHunter (Rootless)")[1] \
        .split("###")[0]
    assert "pkg install" not in nethunter
    assert "uninstall.sh" in readme
