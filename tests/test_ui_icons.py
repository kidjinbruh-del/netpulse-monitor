"""UI contract: no emoji in web assets and no empty icon placeholders."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "netpulse" / "web"


def test_web_assets_have_no_emoji_and_no_empty_icon_placeholders():
    for name in ("app.js", "index.html", "operations.js", "topology.js", "sw.js", "style.css"):
        text = (WEB / name).read_text(encoding="utf-8")
        emoji = [c for c in text if ord(c) >= 0x1F000 or 0x2600 <= ord(c) <= 0x27BF]
        assert not emoji, f"{name}: emoji found: {''.join(sorted(set(emoji)))}"
        escapes = re.findall(r"\\u\{?1F[0-9A-Fa-f]{3}\}?", text)
        assert not escapes, f"{name}: emoji escapes found: {escapes}"

    js = (WEB / "app.js").read_text(encoding="utf-8")
    assert "function professionalIcon(" in js
    assert "function svgIcon(" in js
    assert '? "" : ""' not in js
    assert not re.search(r'<button[^>]*class="mini-btn"[^>]*>\s*</button>', js)
    assert not re.search(r'<a[^>]*class="mini-btn"[^>]*>\s*</a>', js)
    assert 'class="empty-icon"></span>' not in js


def test_cluster_view_has_setup_status_and_refresh_contract():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    for element_id in (
        "cluster-refresh", "cluster-message", "cluster-setup", "cluster-data",
        "cluster-quorum", "cluster-leader", "cluster-source", "cluster-gateways",
        "cluster-checked", "cluster-latency", "cluster-nodes",
    ):
        assert f'id="{element_id}"' in html, element_id
    js = (WEB / "app.js").read_text(encoding="utf-8")
    for marker in (
        "state.configured", "state.setup", "state.gateways", "state.checked_at",
        "state.latency_ms", "state.state === \"degraded\"", "cluster-setup",
        "cluster-gateways", "cluster-checked", "cluster-latency",
    ):
        assert marker in js, marker
    assert 'if (v === "cluster") this.loadCluster()' in js
    assert "Кластер не настроен" in js
