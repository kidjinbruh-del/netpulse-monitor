"""Контрактные тесты статических UI-правок."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "netpulse" / "web"


def test_sysadmin_infrastructure_control_label_contract():
    html = (ROOT / "netpulse" / "web" / "index.html").read_text(encoding="utf-8")
    app = (ROOT / "netpulse" / "web" / "app.js").read_text(encoding="utf-8")
    assert "Контроль инфраструктуры" in html
    assert 'sysadmin: "Контроль инфраструктуры"' in app


def test_sysadmin_empty_states_contract():
    js = (WEB / "app.js").read_text(encoding="utf-8")
    css = (WEB / "style.css").read_text(encoding="utf-8")
    assert "showSkeleton(id)" in js
    assert "emptyState(id" in js
    assert "Ожидание сбора статистики" in js
    assert "Недостаточно данных для прогноза" in js
    assert "Атак не обнаружено" in js
    assert ".skeleton-line" in css


def test_infra_sort_and_quick_actions_contract():
    js = (WEB / "app.js").read_text(encoding="utf-8")
    html = (WEB / "index.html").read_text(encoding="utf-8")
    css = (WEB / "style.css").read_text(encoding="utf-8")
    assert "sortInfra(key)" in js
    assert "traceCur()" in js
    assert "stateHistory" in js
    assert 'data-sort="name"' in html
    assert "tbody tr:nth-child(even)" in css


def test_anomaly_filter_contract():
    js = (WEB / "app.js").read_text(encoding="utf-8")
    html = (WEB / "index.html").read_text(encoding="utf-8")
    assert "setAiFilter(value)" in js
    assert "toggleAiRecent()" in js
    assert "Вы уверены" in js
    assert "только за 15 минут" in html
    assert "Ping" in html and "Jitter" in html


def test_loading_and_adaptive_contract():
    js = (WEB / "app.js").read_text(encoding="utf-8")
    css = (WEB / "style.css").read_text(encoding="utf-8")
    assert "btn.disabled = true" in js
    assert "btn.disabled = false" in js
    assert "@media (max-width: 700px)" in css
    assert ".busy" in css
