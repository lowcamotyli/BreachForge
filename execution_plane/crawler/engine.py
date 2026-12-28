from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import structlog
from playwright.async_api import Request, Route, async_playwright

from control_plane.auth_manager import SessionSnapshot
from execution_plane.crawler.asset_map import AssetMap, AssetMapBuilder
from execution_plane.crawler.js_endpoint_extractor import JsEndpointExtractor

logger = structlog.get_logger(__name__)

_AUTH_HEADER_KEYS = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}
_TRACKED_METHODS = {"POST", "PUT", "PATCH", "DELETE", "GET", "HEAD", "OPTIONS"}
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"\baction\s*=\s*(['\"])(?P<url>.+?)\1", re.IGNORECASE | re.DOTALL)
_FORM_METHOD_RE = re.compile(r"\bmethod\s*=\s*(['\"])(?P<method>.+?)\1", re.IGNORECASE | re.DOTALL)
_SCRIPT_CONTENT_RE = re.compile(r"<script\b[^>]*>(?P<content>.*?)</script>", re.IGNORECASE | re.DOTALL)
_FETCH_RE = re.compile(r"""fetch\(\s*(['"])(?P<url>https?://[^'"]+|/[^'"]*)\1""", re.IGNORECASE)
_AXIOS_METHOD_RE = re.compile(
    r"""axios\.(?:get|post|put|patch|delete|head|options)\(\s*(['"])(?P<url>https?://[^'"]+|/[^'"]*)\1""",
    re.IGNORECASE,
)
_AXIOS_CALL_RE = re.compile(r"""axios\(\s*(['"])(?P<url>https?://[^'"]+|/[^'"]*)\1""", re.IGNORECASE)
_XHR_OPEN_RE = re.compile(
    r"""open\(\s*(['"])(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"])(?P<url>https?://[^'"]+|/[^'"]*)\3""",
    re.IGNORECASE,
)
# Path segments that make a link unsafe to click during passive recon (logging
# the identity out, or triggering an irreversible action) even though it is
# technically in scope and same-origin.
_UNSAFE_LINK_PATTERN = re.compile(
    r"(^|/)(logout|log-out|sign-?out|delete|remove|deactivate|unsubscribe|destroy|cancel-account)(/|$|\?)",
    re.IGNORECASE,
)
_CLICK_SETTLE_MS = 700
_NAVIGATION_WAIT_MS = 1500
_MAX_CLICK_DEPTH = 4
_MAX_CLICKED_LINKS = 80

_CLICK_MATCHING_LINK_JS = """
(hrefToMatch) => {
    const anchors = Array.from(document.querySelectorAll('a[href]'));
    const match = anchors.find(el => el.getAttribute('href') === hrefToMatch || el.href === hrefToMatch);
    if (!match) {
        return false;
    }
    if (match.target && match.target !== '' && match.target !== '_self') {
        return false;
    }
    match.scrollIntoView({block: 'center'});
    match.click();
    return true;
}
"""


@dataclass(slots=True)
class _CapturedRequest:
    url: str
    method: str
    in_scope: bool
    headers: dict[str, str]
    query_params: list[dict[str, str]]
    body_params: list[dict[str, str]]
    post_data: str | None
    auth_status_code: int | None = None
    observed_content_type: str | None = None
    auth_required: bool = False
    source: str | None = None


class CrawlerReconEngine:
    def __init__(
        self,
        session_snapshot: SessionSnapshot,
        target_url: str,
        scope_domains: list[str],
        timeout_minutes: int = 10,
    ) -> None:
        self._session_snapshot = session_snapshot
        self._target_url = target_url
        self._scope_domains = [domain.lower().strip() for domain in scope_domains if domain.strip()]
        self._timeout_seconds = max(timeout_minutes, 1) * 60
        self._asset_map_builder = AssetMapBuilder()
        self._js_extractor = JsEndpointExtractor()
        self._js_secret_findings: list[dict[str, Any]] = []

    async def run(self) -> AssetMap:
        deadline = time.monotonic() + self._timeout_seconds
        captured: dict[tuple[str, str], _CapturedRequest] = {}

        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=True, executable_path=os.getenv("PROOFSCAN_CHROMIUM_PATH") or None
            )
            context = await browser.new_context(
                extra_http_headers=self._session_snapshot.auth_headers or None,
                ignore_https_errors=True,
            )
            if self._session_snapshot.cookies:
                await context.add_cookies(self._session_snapshot.cookies)
            storage_seed_script = self._build_storage_seed_script()
            if storage_seed_script is not None:
                # Many SPAs decide client-side whether the user is "logged in"
                # (and so whether to render a protected route at all, or
                # bounce straight to /login) by reading a token out of
                # localStorage/sessionStorage, not by looking at cookies or
                # request headers. AuthManager already captures both during
                # login (see SessionSnapshot.local_storage/.session_storage in
                # control_plane/auth_manager.py) but, until now, nothing ever
                # replayed them into the crawler's browser context — so the
                # app's own JS always treated the crawl as unauthenticated,
                # regardless of how correctly the session was bootstrapped.
                # add_init_script runs before any page script, which is
                # required for the app's own startup auth check to see it.
                await context.add_init_script(script=storage_seed_script)

            async def route_handler(route: Route) -> None:
                if self._is_in_scope(route.request.url):
                    await route.continue_()
                    return
                await route.abort()

            await context.route("**/*", route_handler)
            page = await context.new_page()

            def on_request(request: Request) -> None:
                if request.resource_type not in {"xhr", "fetch"}:
                    return
                if request.method.upper() not in _TRACKED_METHODS:
                    return
                request_url = self._strip_query(request.url)
                query_params = self._extract_query_params(request.url)
                body_params = self._extract_body_params(request.method, request.post_data, request.headers)
                in_scope = self._is_in_scope(request.url)
                key = (request_url, request.method.upper())
                captured[key] = _CapturedRequest(
                    url=request_url,
                    method=request.method.upper(),
                    in_scope=in_scope,
                    headers=dict(request.headers),
                    query_params=query_params,
                    body_params=body_params,
                    post_data=request.post_data,
                )

            def on_response(response: Any) -> None:
                request = response.request
                if request.resource_type not in {"xhr", "fetch"}:
                    return
                request_url = self._strip_query(request.url)
                key = (request_url, request.method.upper())
                observed = captured.get(key)
                if observed is None:
                    return
                observed.auth_status_code = response.status
                observed_content_type = response.headers.get("content-type")
                observed.observed_content_type = observed_content_type

            page.on("request", on_request)
            page.on("response", on_response)

            visited_hrefs: set[str] = set()
            if await self._navigate(page, self._target_url, deadline):
                await self._capture_discovered_endpoints(page=page, base_url=page.url, captured=captured)
                # Single-page apps (React/Vue/Angular with client-side routing) are
                # explored by clicking same-origin links in the live DOM, not by
                # page.goto()-ing each discovered href: a fresh navigation re-requests
                # the path from the server, which for a pure client-routed path (e.g.
                # "/dashboard") typically 404s, since that path is never a real server
                # route — it only exists once the SPA's own router mounts it after a
                # click. Clicking lets the app's router (pushState) and the
                # component's own data-fetching effects run normally, so their real
                # XHR/fetch calls to the backend API — the endpoints we actually want
                # to find — get captured by the request/response listeners above.
                await self._explore_spa(page=page, deadline=deadline, captured=captured, visited_hrefs=visited_hrefs, depth=0)

            await self._probe_method_coverage(context, captured, deadline)
            await self._annotate_auth_requirements(playwright, captured, deadline)
            await context.close()
            await browser.close()

        for request in captured.values():
            self._asset_map_builder.add_endpoint(
                url=request.url,
                method=request.method,
                in_scope=request.in_scope,
                auth_required=request.auth_required,
                parameters=request.query_params + request.body_params,
                source=request.source or "crawler",
                observed_content_type=request.observed_content_type,
                example_response_code=request.auth_status_code,
            )

        asset_map = self._asset_map_builder.build()
        logger.info("crawler_recon_completed", endpoint_count=len(asset_map.endpoints))
        return asset_map

    def _build_storage_seed_script(self) -> str | None:
        local_storage = self._session_snapshot.local_storage or {}
        session_storage = self._session_snapshot.session_storage or {}
        if not local_storage and not session_storage:
            return None
        return (
            "(() => {"
            f"const local = {json.dumps(local_storage)};"
            f"const session = {json.dumps(session_storage)};"
            "try { for (const k in local) { window.localStorage.setItem(k, local[k]); } } catch (e) {}"
            "try { for (const k in session) { window.sessionStorage.setItem(k, session[k]); } } catch (e) {}"
            "})();"
        )

    async def _navigate(self, page: Any, url: str, deadline: float) -> bool:
        remaining_ms = int(max((deadline - time.monotonic()) * 1000, 0))
        if remaining_ms <= 0:
            return False
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=remaining_ms)
            return True
        except Exception:
            return time.monotonic() < deadline

    async def _extract_discovered_links(self, page: Any) -> list[str]:
        hrefs = await page.eval_on_selector_all(
            "a[href]",
            "elements => elements.flatMap(el => [el.getAttribute('href'), el.href]).filter(Boolean)",
        )
        if not isinstance(hrefs, list):
            return []
        links: list[str] = []
        for href in hrefs:
            if not isinstance(href, str):
                continue
            resolved = urljoin(page.url, href)
            parsed = urlparse(resolved)
            if not parsed.hostname:
                continue
            if not self._is_in_scope(resolved):
                continue
            links.append(resolved)
        return links

    def _register_discovered_link(self, link: str) -> None:
        """Record a discovered href as a known (page) route, regardless of
        whether it was actually clicked/explored (depth/time/link budgets can
        stop exploration before every discovered link is visited)."""
        if not self._is_in_scope(link):
            return
        self._asset_map_builder.add_endpoint(
            url=self._strip_query(link),
            method="GET",
            in_scope=True,
            auth_required=False,
            parameters=self._extract_query_params(link),
            source="crawler",
            observed_content_type=None,
            example_response_code=None,
        )

    def _is_unsafe_to_click(self, link: str) -> bool:
        """True for links whose path looks like it performs an action (log the
        session out, delete/deactivate something) rather than navigate to a
        page. Recon must not trigger these as a side effect of exploring."""
        return bool(_UNSAFE_LINK_PATTERN.search(urlparse(link).path))

    async def _explore_spa(
        self,
        page: Any,
        deadline: float,
        captured: dict[tuple[str, str], _CapturedRequest],
        visited_hrefs: set[str],
        depth: int,
    ) -> None:
        if depth >= _MAX_CLICK_DEPTH or time.monotonic() >= deadline:
            return
        current_page_url = page.url
        links = await self._extract_discovered_links(page)
        for link in links:
            if time.monotonic() >= deadline or len(visited_hrefs) >= _MAX_CLICKED_LINKS:
                return
            stripped = self._strip_query(link)
            if stripped in visited_hrefs:
                continue
            visited_hrefs.add(stripped)
            self._register_discovered_link(link)
            if self._is_unsafe_to_click(link):
                continue
            if not await self._click_link(page, link, deadline):
                continue
            await self._capture_discovered_endpoints(page=page, base_url=page.url, captured=captured)
            await self._explore_spa(
                page=page, deadline=deadline, captured=captured, visited_hrefs=visited_hrefs, depth=depth + 1
            )
            await self._return_to(page, current_page_url, deadline)

    async def _click_link(self, page: Any, link: str, deadline: float) -> bool:
        remaining_ms = int(max((deadline - time.monotonic()) * 1000, 0))
        if remaining_ms <= 0:
            return False
        try:
            # A click on a client-routed <a> usually triggers no real browser
            # navigation at all (the router intercepts it with pushState), so
            # we cannot generically "wait for navigation" here. expect_navigation
            # covers the case where it *does* cause a full reload (a plain
            # server-rendered link); its timeout is the expected, common path
            # for pure client-side routing and is not treated as an error.
            try:
                async with page.expect_navigation(timeout=min(_NAVIGATION_WAIT_MS, remaining_ms)):
                    clicked = await page.evaluate(_CLICK_MATCHING_LINK_JS, link)
            except Exception:
                clicked = await page.evaluate(_CLICK_MATCHING_LINK_JS, link)
            if not clicked:
                return False
            await page.wait_for_timeout(min(_CLICK_SETTLE_MS, remaining_ms))
            return True
        except Exception:
            return False

    async def _return_to(self, page: Any, previous_url: str, deadline: float) -> None:
        if page.url == previous_url:
            return
        remaining_ms = int(max((deadline - time.monotonic()) * 1000, 0))
        if remaining_ms <= 0:
            return
        try:
            await page.go_back(timeout=min(_NAVIGATION_WAIT_MS, remaining_ms), wait_until="domcontentloaded")
        except Exception:
            pass
        if page.url != previous_url:
            # The app didn't restore the exact prior state via history
            # back-navigation (e.g. it doesn't listen for popstate). Re-entering
            # through a fresh goto() to the original client-routed path would
            # often 404 server-side (see the comment in run()), so we accept
            # drifting to whatever state go_back() left us in rather than risk
            # that; the visited_hrefs set still prevents re-exploring the same
            # link from here.
            return

    async def _capture_discovered_endpoints(
        self,
        page: Any,
        base_url: str,
        captured: dict[tuple[str, str], _CapturedRequest],
    ) -> None:
        html_content = await page.content()
        for form in self._extract_form_endpoints(html_content):
            form_url = urljoin(base_url, form["url"])
            if not self._is_in_scope(form_url):
                continue
            method = form["method"].upper()
            key = (self._strip_query(form_url), method)
            captured.setdefault(
                key,
                _CapturedRequest(
                    url=self._strip_query(form_url),
                    method=method,
                    in_scope=True,
                    headers={},
                    query_params=self._extract_query_params(form_url),
                    body_params=[],
                    post_data=None,
                ),
            )

        script_snippets = [*self._extract_inline_scripts(html_content)]
        for script_src in await self._extract_script_sources(page):
            if not self._is_in_scope(script_src):
                continue
            try:
                response = await page.context.request.get(script_src, timeout=3000)
                if response.ok:
                    js_content = await response.text()
                    script_snippets.append(js_content)
                    self._js_secret_findings.extend(
                        self._js_extractor.extract_secrets(js_content=js_content, source_url=script_src)
                    )
                    sourcemap_urls = self._js_extractor.extract_sourcemap_urls(
                        js_content=js_content,
                        script_url=script_src,
                    )
                    if urlparse(script_src).path.lower().endswith(".js"):
                        fallback_sourcemap_url = f"{script_src}.map"
                        if fallback_sourcemap_url not in sourcemap_urls:
                            sourcemap_urls.append(fallback_sourcemap_url)
                    for sourcemap_url in sourcemap_urls:
                        route_hints = await self._js_extractor.extract_from_sourcemap(
                            sourcemap_url=sourcemap_url,
                            base_url=base_url,
                        )
                        for route_hint in route_hints:
                            resolved_hint = urljoin(base_url, route_hint["endpoint"])
                            if not self._is_in_scope(resolved_hint):
                                continue
                            self._asset_map_builder.add_endpoint(
                                url=self._strip_query(resolved_hint),
                                method=route_hint.get("method", "GET"),
                                in_scope=True,
                                auth_required=False,
                                parameters=self._extract_query_params(resolved_hint),
                                source=route_hint.get("source", "JS"),
                                observed_content_type=None,
                                example_response_code=None,
                            )
            except Exception:
                continue

        for script in script_snippets:
            for endpoint in self._js_extractor.extract(script):
                endpoint_url = endpoint["endpoint"]
                resolved = urljoin(base_url, endpoint_url)
                if not self._is_in_scope(resolved):
                    continue
                normalized_url = self._strip_query(resolved)
                method = endpoint.get("method", "GET")
                key = (normalized_url, method)
                captured.setdefault(
                    key,
                    _CapturedRequest(
                        url=normalized_url,
                        method=method,
                        in_scope=True,
                        headers={},
                        query_params=self._extract_query_params(resolved),
                        body_params=[],
                        post_data=None,
                        source=endpoint.get("source", "JS"),
                    ),
                )
            for endpoint_url in self._extract_js_fetch_urls(script):
                resolved = urljoin(base_url, endpoint_url)
                if not self._is_in_scope(resolved):
                    continue
                normalized_url = self._strip_query(resolved)
                key = (normalized_url, "GET")
                captured.setdefault(
                    key,
                    _CapturedRequest(
                        url=normalized_url,
                        method="GET",
                        in_scope=True,
                        headers={},
                        query_params=self._extract_query_params(resolved),
                        body_params=[],
                        post_data=None,
                        source="JS",
                    ),
                )

    async def _extract_script_sources(self, page: Any) -> list[str]:
        sources = await page.eval_on_selector_all(
            "script[src]",
            "elements => elements.map(el => el.src).filter(Boolean)",
        )
        if not isinstance(sources, list):
            return []
        urls: list[str] = []
        for source in sources:
            if not isinstance(source, str):
                continue
            resolved = urljoin(page.url, source)
            if self._is_in_scope(resolved):
                urls.append(resolved)
        return urls

    def _extract_inline_scripts(self, html_content: str) -> list[str]:
        scripts: list[str] = []
        for match in _SCRIPT_CONTENT_RE.finditer(html_content):
            content = match.group("content").strip()
            if content:
                scripts.append(content)
        return scripts

    def _extract_js_fetch_urls(self, js_content: str) -> list[str]:
        discovered: list[str] = []
        for matcher in (_FETCH_RE, _AXIOS_METHOD_RE, _AXIOS_CALL_RE, _XHR_OPEN_RE):
            for match in matcher.finditer(js_content):
                url_value = match.groupdict().get("url")
                if isinstance(url_value, str) and url_value:
                    discovered.append(url_value.strip())
        return discovered

    def _extract_form_endpoints(self, html_content: str) -> list[dict[str, str]]:
        discovered: list[dict[str, str]] = []
        for form_match in _FORM_RE.finditer(html_content):
            form_tag = form_match.group(0)
            action_match = _FORM_ACTION_RE.search(form_tag)
            if action_match is None:
                continue
            method_match = _FORM_METHOD_RE.search(form_tag)
            method = (method_match.group("method") if method_match else "GET").strip().upper()
            if method not in _TRACKED_METHODS:
                method = "GET"
            url = action_match.group("url").strip()
            if not url:
                continue
            discovered.append({"url": url, "method": method})
        return discovered

    async def _probe_method_coverage(
        self,
        context: Any,
        captured: dict[tuple[str, str], _CapturedRequest],
        deadline: float,
    ) -> None:
        base_endpoints = list({request.url for request in captured.values() if request.in_scope})
        for endpoint_url in base_endpoints:
            for probe_method in ("HEAD", "OPTIONS"):
                if time.monotonic() >= deadline:
                    return
                key = (endpoint_url, probe_method)
                if key in captured:
                    continue
                remaining_ms = int(max((deadline - time.monotonic()) * 1000, 0))
                if remaining_ms <= 0:
                    return
                try:
                    response = await context.request.fetch(endpoint_url, method=probe_method, timeout=remaining_ms)
                except Exception:
                    continue
                if response.status == 405:
                    continue
                captured[key] = _CapturedRequest(
                    url=endpoint_url,
                    method=probe_method,
                    in_scope=True,
                    headers={},
                    query_params=self._extract_query_params(endpoint_url),
                    body_params=[],
                    post_data=None,
                    auth_status_code=response.status,
                    observed_content_type=response.headers.get("content-type"),
                )
                if probe_method == "OPTIONS":
                    allow_header = response.headers.get("allow", "")
                    for allow_method in [value.strip().upper() for value in allow_header.split(",") if value.strip()]:
                        if allow_method not in _TRACKED_METHODS:
                            continue
                        allow_key = (endpoint_url, allow_method)
                        captured.setdefault(
                            allow_key,
                            _CapturedRequest(
                                url=endpoint_url,
                                method=allow_method,
                                in_scope=True,
                                headers={},
                                query_params=self._extract_query_params(endpoint_url),
                                body_params=[],
                                post_data=None,
                            ),
                        )

    async def _annotate_auth_requirements(
        self,
        playwright: Any,
        captured: dict[tuple[str, str], _CapturedRequest],
        deadline: float,
    ) -> None:
        unauth_context = await playwright.request.new_context(ignore_https_errors=True)
        try:
            # Snapshot before iterating: each await below yields control back to the
            # event loop, where the page's still-active route handler keeps adding
            # newly observed requests to `captured`, which raised
            # "RuntimeError: dictionary changed size during iteration" here.
            for request in list(captured.values()):
                if time.monotonic() >= deadline or not request.in_scope:
                    break
                unauth_status = await self._probe_without_auth(unauth_context, request, deadline)
                has_auth_headers = any(k.lower() in _AUTH_HEADER_KEYS for k in request.headers)
                request.auth_required = (
                    unauth_status in {401, 403}
                    and (has_auth_headers or (request.auth_status_code is not None and request.auth_status_code not in {401, 403}))
                )
        finally:
            await unauth_context.dispose()

    async def _probe_without_auth(self, request_context: Any, request: _CapturedRequest, deadline: float) -> int | None:
        remaining_ms = int(max((deadline - time.monotonic()) * 1000, 0))
        if remaining_ms <= 0:
            return None
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in _AUTH_HEADER_KEYS
        }
        try:
            response = await request_context.fetch(
                request.url,
                method=request.method,
                headers=headers or None,
                data=request.post_data,
                timeout=remaining_ms,
            )
            return response.status
        except Exception:
            return None

    def _is_in_scope(self, url: str, allowed_domains: list[str] | None = None) -> bool:
        scoped_domains = (
            [domain.lower().strip() for domain in allowed_domains if domain.strip()]
            if allowed_domains is not None
            else self._scope_domains
        )
        hostname = (urlparse(url).hostname or "").lower()
        if not hostname:
            return False
        for domain in scoped_domains:
            if hostname == domain or hostname.endswith(f".{domain}"):
                return True
        return False

    def _strip_query(self, url: str) -> str:
        parsed = urlparse(url)
        return urlunparse(parsed._replace(query="", fragment=""))

    def _extract_query_params(self, url: str) -> list[dict[str, str]]:
        parsed = urlparse(url)
        params: list[dict[str, str]] = []
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            params.append({"name": key, "location": "query", "type": self._guess_type(value)})
        return params

    def _extract_body_params(self, method: str, post_data: str | None, headers: dict[str, str]) -> list[dict[str, str]]:
        if method.upper() not in {"POST", "PUT", "PATCH"} or not post_data:
            return []
        content_type = headers.get("content-type", "").lower()
        params: list[dict[str, str]] = []
        if "application/json" in content_type:
            try:
                payload = json.loads(post_data)
            except json.JSONDecodeError:
                return []
            if isinstance(payload, dict):
                for key, value in payload.items():
                    params.append({"name": str(key), "location": "body", "type": self._guess_type(value)})
            return params
        if "application/x-www-form-urlencoded" in content_type:
            for key, value in parse_qsl(post_data, keep_blank_values=True):
                params.append({"name": key, "location": "body", "type": self._guess_type(value)})
        return params

    def _guess_type(self, value: Any) -> str:
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer"
        if isinstance(value, float):
            return "number"
        value_str = str(value)
        if value_str.isdigit():
            return "integer"
        return "string"


def run_crawler(scan_id: str) -> None:
    """RQ-callable entrypoint for reconnaissance phase."""
    asyncio.run(_run_crawler_async(scan_id))


async def _run_crawler_async(scan_id: str) -> None:
    from uuid import UUID

    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from control_plane.orchestrator import ScanOrchestrator
    from control_plane.reporting import ReportingService
    from storage.db.models import AssetMap as AssetMapRecord
    from storage.db.models import AuthContext, Endpoint as EndpointRecord, Scan, Target
    from storage.db.session import AsyncSessionLocal
    from storage.evidence.store import EvidenceStore

    scan_uuid = UUID(scan_id)
    try:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Scan)
                .where(Scan.id == scan_uuid)
                .options(
                    selectinload(Scan.target),
                    selectinload(Scan.auth_context),
                )
            )
            scan = result.scalar_one_or_none()
            if scan is None:
                raise LookupError(f"Scan not found: {scan_id}")

            target = scan.target
            if target is None:
                raise LookupError(f"Target not found for scan: {scan_id}")
            if not isinstance(target, Target):
                raise LookupError(f"Invalid target relation for scan: {scan_id}")

            auth_context = scan.auth_context
            target_url = target.url
            target_config = target.config if isinstance(target.config, dict) else {}
            unauth_mode = bool(target_config.get("unauth_mode"))

            if auth_context is None:
                if not unauth_mode:
                    raise LookupError(f"Auth context not found for scan: {scan_id}")
                snapshot_payload: dict[str, object] = {}
                auth_type = "none"
            else:
                if not isinstance(auth_context, AuthContext):
                    raise LookupError(f"Invalid auth context relation for scan: {scan_id}")
                snapshot_payload = auth_context.session_snapshot if isinstance(auth_context.session_snapshot, dict) else {}
                auth_type = auth_context.type

            raw_domains = target_config.get("allowed_domains")
            scope_domains = (
                [domain for domain in raw_domains if isinstance(domain, str) and domain.strip()]
                if isinstance(raw_domains, list)
                else []
            )
            if not scope_domains:
                parsed_target_host = urlparse(target_url).hostname
                if isinstance(parsed_target_host, str) and parsed_target_host:
                    scope_domains = [parsed_target_host]

        if auth_type == "none":
            session_snapshot = SessionSnapshot(scan_id=scan_uuid, cookies=[], auth_headers={}, csrf_tokens={})
        else:
            from control_plane.auth_manager import AuthManager, default_pause_scan
            from control_plane.auth_manager import _build_auth_input_from_snapshot

            auth_manager = AuthManager(scan_uuid, AsyncSessionLocal, default_pause_scan)
            try:
                auth_input = _build_auth_input_from_snapshot(auth_type, snapshot_payload, scan_uuid)
                await auth_manager.bootstrap(auth_input)
                session_snapshot = await auth_manager.get_session_snapshot(scan_uuid)
            finally:
                await auth_manager.close()

        engine = CrawlerReconEngine(
            session_snapshot=session_snapshot,
            target_url=target_url,
            scope_domains=scope_domains,
        )
        asset_map = await engine.run()

        to_dict_method = getattr(asset_map, "to_dict", None)
        if callable(to_dict_method):
            asset_map_dict = to_dict_method()
            if isinstance(asset_map_dict, dict):
                asset_map_dict["js_secret_findings"] = engine._js_secret_findings
        else:
            asset_map_dict = {
                "target_url": target_url,
                "endpoints": [
                    {
                        "url_pattern": endpoint.url_pattern,
                        "method": endpoint.method,
                        "in_scope": endpoint.in_scope,
                        "auth_required": endpoint.auth_required,
                        "parameters": endpoint.parameters,
                        "source": endpoint.source,
                        "observed_content_type": endpoint.observed_content_type,
                        "example_response_code": endpoint.example_response_code,
                    }
                    for endpoint in asset_map.endpoints
                ],
                "js_secret_findings": engine._js_secret_findings,
            }

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Scan)
                .where(Scan.id == scan_uuid)
                .options(selectinload(Scan.asset_map).selectinload(AssetMapRecord.endpoints))
            )
            scan_record = result.scalar_one_or_none()
            if scan_record is None:
                raise LookupError(f"Scan not found for asset-map persistence: {scan_id}")

            asset_map_record = scan_record.asset_map
            if asset_map_record is None:
                asset_map_record = AssetMapRecord(scan_id=scan_uuid)
                db.add(asset_map_record)
                await db.flush()
            else:
                asset_map_record.endpoints.clear()
                await db.flush()

            for endpoint in asset_map.endpoints:
                db.add(
                    EndpointRecord(
                        asset_map_id=asset_map_record.id,
                        url_pattern=endpoint.url_pattern,
                        method=endpoint.method,
                        auth_required=endpoint.auth_required,
                        parameters=endpoint.parameters,
                        # AssetMapBuilder tracks `source` as list[EndpointSource] (an
                        # endpoint can be discovered by more than one route), but the
                        # `endpoints.source` DB column is a single VARCHAR(32). Persist
                        # the primary (first-seen) source, matching the convention
                        # AssetMapBuilder.source_summary() already uses.
                        source=(
                            endpoint.source[0]
                            if isinstance(endpoint.source, list) and endpoint.source
                            else (endpoint.source if isinstance(endpoint.source, str) else "crawler")
                        ),
                        observed_content_type=endpoint.observed_content_type,
                        example_response_code=endpoint.example_response_code,
                    )
                )

            await db.commit()

        async with AsyncSessionLocal() as db:
            evidence_store = EvidenceStore()
            reporting_service = ReportingService(db=db, evidence_store=evidence_store)
            orchestrator = ScanOrchestrator(AsyncSessionLocal, reporting_service)
            await orchestrator.on_recon_complete(scan_uuid, asset_map_dict)
    except Exception as exc:
        logger.exception("crawler_recon_failed", scan_id=scan_id, error=str(exc))
        try:
            async with AsyncSessionLocal() as db:
                evidence_store = EvidenceStore()
                reporting_service = ReportingService(db=db, evidence_store=evidence_store)
                orchestrator = ScanOrchestrator(AsyncSessionLocal, reporting_service)
                await orchestrator.on_scan_failed(scan_uuid, str(exc))
        except Exception as failure_exc:
            logger.exception("crawler_recon_failure_handler_failed", scan_id=scan_id, error=str(failure_exc))
        raise
