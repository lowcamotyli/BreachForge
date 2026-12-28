"""Unit tests for the SPA-aware link exploration added to CrawlerReconEngine.

These target the pure, synchronous decision points of the click-through
navigation strategy (see execution_plane/crawler/engine.py) without needing a
real Playwright browser: which links are safe to click during passive recon,
and that link registration doesn't require clicking to record a route.
"""
from __future__ import annotations

from control_plane.auth_manager import SessionSnapshot
from execution_plane.crawler.engine import CrawlerReconEngine


def _engine() -> CrawlerReconEngine:
    return CrawlerReconEngine(
        session_snapshot=SessionSnapshot(scan_id=None, cookies=[], auth_headers={}, csrf_tokens={}),
        target_url="http://example.test/",
        scope_domains=["example.test"],
    )


def test_logout_link_is_unsafe_to_click() -> None:
    engine = _engine()
    assert engine._is_unsafe_to_click("http://example.test/logout") is True


def test_destructive_action_links_are_unsafe_to_click() -> None:
    engine = _engine()
    for path in [
        "http://example.test/account/delete",
        "http://example.test/users/5/deactivate",
        "http://example.test/sign-out",
        "http://example.test/subscription/cancel-account",
    ]:
        assert engine._is_unsafe_to_click(path) is True, path


def test_ordinary_navigation_link_is_safe_to_click() -> None:
    engine = _engine()
    for path in [
        "http://example.test/dashboard",
        "http://example.test/my-profile",
        "http://example.test/orders/42",
    ]:
        assert engine._is_unsafe_to_click(path) is False, path


def test_register_discovered_link_records_in_scope_endpoint() -> None:
    engine = _engine()
    engine._register_discovered_link("http://example.test/dashboard?tab=2")
    asset_map = engine._asset_map_builder.build()
    patterns = {endpoint.url_pattern for endpoint in asset_map.endpoints}
    assert "http://example.test/dashboard" in patterns


def test_register_discovered_link_ignores_out_of_scope_link() -> None:
    engine = _engine()
    engine._register_discovered_link("http://attacker.test/evil")
    asset_map = engine._asset_map_builder.build()
    assert asset_map.endpoints == []


def test_storage_seed_script_is_none_when_snapshot_has_no_storage() -> None:
    engine = _engine()
    assert engine._build_storage_seed_script() is None


def test_storage_seed_script_embeds_local_and_session_storage() -> None:
    snapshot = SessionSnapshot(
        scan_id=None,
        cookies=[],
        auth_headers={},
        csrf_tokens={},
        local_storage={"token": "abc.def.ghi"},
        session_storage={"csrf": "xyz"},
    )
    engine = CrawlerReconEngine(
        session_snapshot=snapshot,
        target_url="http://example.test/",
        scope_domains=["example.test"],
    )
    script = engine._build_storage_seed_script()
    assert script is not None
    assert "localStorage.setItem" in script
    assert "sessionStorage.setItem" in script
    assert '"token": "abc.def.ghi"' in script
    assert '"csrf": "xyz"' in script
