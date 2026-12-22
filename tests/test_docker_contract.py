from pathlib import Path
import importlib.util

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_uses_python312_and_data_volume():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "python:3.12-slim" in text
    assert 'VOLUME ["/data"]' in text
    assert "EXPOSE 8770" in text
    assert "healthz" in text


def test_compose_contains_core_observability_services():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "netpulse:" in text
    assert "prometheus:" in text
    assert "grafana:" in text
    assert "alertmanager:" in text
    assert 'NETPULSE_NO_BROWSER: "1"' in text
    assert "tools/docker_entrypoint.py" in text
    assert "netpulse_metrics_token" in text
    assert "netpulse_alertmanager_token" in text


def test_compose_secrets_are_local_gitignored_files():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "deploy/observability/secrets/" in gitignore
    root = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    observability = yaml.safe_load(
        (ROOT / "deploy" / "observability" / "compose.yml").read_text(encoding="utf-8"))
    expected = {
        "netpulse_metrics_token", "netpulse_alertmanager_token",
        "grafana_admin_password",
    }
    assert set(root["secrets"]) == expected
    assert set(observability["secrets"]) == expected
    for config in (root, observability):
        for secret in config["secrets"].values():
            assert secret["file"].startswith("./")
            assert "secrets/" in secret["file"]
            assert secret["file"].endswith(".txt")
    for name in expected:
        assert root["secrets"][name]["file"].endswith(f"/secrets/{name}.txt")


def test_compose_bind_mounts_and_configs_exist():
    for compose_path, base in (
        (ROOT / "docker-compose.yml", ROOT),
        (ROOT / "deploy" / "observability" / "compose.yml",
         ROOT / "deploy" / "observability"),
    ):
        compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        for service_name, service in compose["services"].items():
            for mount in service.get("volumes", []):
                if isinstance(mount, str) and mount.startswith("./"):
                    host_path = mount.split(":", 1)[0]
                    assert (base / host_path).exists(), (service_name, host_path)
            assert service.get("image") or service.get("build"), service_name


def test_init_secrets_creates_distinct_ascii_files_without_overwrite(tmp_path):
    path = ROOT / "deploy" / "observability" / "init_secrets.py"
    spec = importlib.util.spec_from_file_location("netpulse_init_secrets", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    results = module.generate(tmp_path)
    assert [action for _, action, _ in results] == ["created"] * 3
    values = [(tmp_path / name).read_text(encoding="ascii")
              for name, _ in module.SPECS]
    assert len(set(values)) == 3
    for value in values:
        assert 32 <= len(value) <= 256
        assert all(33 <= ord(char) <= 126 for char in value)
    first = values[0]
    again = module.generate(tmp_path)
    assert [action for _, action, _ in again] == ["exists"] * 3
    assert (tmp_path / module.SPECS[0][0]).read_text(encoding="ascii") == first


def test_windows_only_modules_do_not_break_import_contract():
    for f in ("netpulse/watchdog.py", "core/secrets.py"):
        text = (ROOT / f).read_text(encoding="utf-8")
        assert "win32" in text.lower() or "dpapi" in text.lower() or "powershell" in text.lower()
