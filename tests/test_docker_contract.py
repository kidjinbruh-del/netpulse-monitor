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
    assert "caddy:" in text
    assert 'profiles: [production]' in text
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
    assert set(root["secrets"]) >= expected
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


def test_production_caddy_profile_contract():
    root = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    caddy = root["services"]["caddy"]
    assert caddy["profiles"] == ["production"]
    assert "127.0.0.1:443:443" in caddy["ports"]
    caddyfile = (ROOT / "deploy" / "production" / "Caddyfile").read_text(encoding="utf-8")
    assert "local_certs" in caddyfile
    assert "localhost {" in caddyfile
    assert "127.0.0.1" not in caddyfile.split("localhost {", 1)[0]
    assert "reverse_proxy netpulse:8770" in caddyfile
    assert "Strict-Transport-Security" in caddyfile
    assert "X-Frame-Options" in caddyfile
    assert "X-Content-Type-Options" in caddyfile
    assert "Permissions-Policy" in caddyfile
    assert "redir https://localhost" in caddyfile


def test_kubernetes_and_helm_contract():
    manifest = (ROOT / "deploy" / "kubernetes" / "netpulse.yaml").read_text(encoding="utf-8")
    assert "kind: Deployment" in manifest
    assert "readinessProbe:" in manifest
    assert "livenessProbe:" in manifest
    assert "kind: PersistentVolumeClaim" in manifest
    chart = (ROOT / "deploy" / "helm" / "Chart.yaml").read_text(encoding="utf-8")
    assert "name: netpulse" in chart
    assert (ROOT / "deploy" / "helm" / "templates" / "deployment.yaml").is_file()
    assert (ROOT / "deploy" / "helm" / "templates" / "service.yaml").is_file()


def test_observability_compose_resolves_netpulse_host_gateway():
    observability = yaml.safe_load(
        (ROOT / 'deploy' / 'observability' / 'compose.yml').read_text(encoding='utf-8'))
    for service in ('prometheus', 'alertmanager'):
        assert 'netpulse:host-gateway' in observability['services'][service]['extra_hosts']


def test_docker_runtime_is_non_root():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "adduser --system --ingroup netpulse" in dockerfile
    assert "USER netpulse" in dockerfile


def test_otel_enterprise_profile_contract():
    root = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    collector = root["services"]["otel-collector"]
    assert collector["profiles"] == ["enterprise"]
    assert "127.0.0.1:4317:4317" in collector["ports"]
    assert "127.0.0.1:4318:4318" in collector["ports"]
    config = (ROOT / "deploy" / "otel" / "otelcol.yaml").read_text(encoding="utf-8")
    assert "receivers:" in config
    assert "otlp:" in config
    assert "traces:" in config
    assert "metrics:" in config
    assert "logs:" in config


def test_redis_enterprise_profile_contract():
    root = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    redis = root["services"]["redis"]
    assert redis["profiles"] == ["enterprise"]
    assert redis["image"] == "redis:8.4-alpine"
    assert "redis_password" in redis["secrets"]
    assert "appendonly" in " ".join(redis["command"])
    assert "redis_password.txt" in root["secrets"]["redis_password"]["file"]


def test_postgres_enterprise_profile_contract():
    root = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    postgres = root["services"]["postgres"]
    assert postgres["profiles"] == ["enterprise"]
    assert postgres["image"] == "postgres:18.1"
    assert "postgres_password" in postgres["secrets"]
    assert (ROOT / "deploy" / "postgres" / "init.sql").is_file()
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "deploy/postgres/secrets/" in gitignore


def test_sqlite_postgres_export_contract(tmp_path):
    import importlib.util
    import sqlite3

    source = tmp_path / "network_stats.db"
    connection = sqlite3.connect(source)
    connection.execute("CREATE TABLE traffic (id INTEGER PRIMARY KEY, timestamp TEXT, speed REAL)")
    connection.execute("INSERT INTO traffic(timestamp,speed) VALUES (?,?)", ("2026-12-23T00:00:00Z", 1.25))
    connection.commit()
    connection.close()

    script = ROOT / "deploy" / "postgres" / "export_sqlite.py"
    spec = importlib.util.spec_from_file_location("netpulse_pg_export", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "export.json"
    destination, counts = module.export_database(source, output)
    payload = __import__("json").loads(destination.read_text(encoding="utf-8"))
    assert counts["traffic"] == 1
    assert payload["traffic"][0]["speed"] == 1.25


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
