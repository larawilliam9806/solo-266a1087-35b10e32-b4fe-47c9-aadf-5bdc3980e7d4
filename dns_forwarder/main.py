"""FastAPI 入口：页面 + 规则/上游/缓存/解析 API + UDP 监听口。"""
from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .cache import DnsCache
from .models import name_matches_suffix, normalize_name, normalize_suffix
from .resolver import Resolver
from .rules import RuleStore
from .udp_server import (
    MIN_UDP_SIZE,
    SERVER_UDP_SIZE,
    UdpDnsServer,
    UdpQueryTimeout,
    udp_trial,
)
from .upstream import Upstream, UpstreamRegistry

STATIC_DIR = Path(__file__).parent / "static"
log = logging.getLogger("dns_forwarder")


class RuleBody(BaseModel):
    suffix: str = Field("", description="后缀；空串或 * 表示默认规则")
    upstream_id: str


class DelayBody(BaseModel):
    delay_seconds: float = Field(ge=0, le=30)


def _effective_upstream(snapshot: dict[str, tuple[str, int]], name: str) -> str:
    """在某一版规则快照上做最长匹配，返回上游 id。"""
    candidates = [s for s in snapshot if name_matches_suffix(name, s)]
    best = max(candidates, key=len)
    return snapshot[best][0]


def _build_upstreams() -> list[Upstream]:
    def one(prefix: str, default_id: str, default_host: str) -> Upstream:
        uid = os.getenv(f"{prefix}_ID", default_id)
        host = os.getenv(f"{prefix}_HOST", default_host)
        return Upstream(
            id=uid,
            label=os.getenv(f"{prefix}_LABEL", uid),
            host=host,
            dns_port=int(os.getenv(f"{prefix}_DNS_PORT", "53")),
            control_port=int(os.getenv(f"{prefix}_CONTROL_PORT", "8080")),
        )

    return [
        one("UPSTREAM1", "upstream-a", "upstream-a"),
        one("UPSTREAM2", "upstream-b", "upstream-b"),
    ]


def create_app(
    upstreams: UpstreamRegistry | None = None,
    rules: RuleStore | None = None,
    cache: DnsCache | None = None,
    udp_host: str | None = None,
    udp_port: int | None = None,
    udp_enabled: bool | None = None,
    udp_trial_target: tuple[str, int] | None = None,
) -> FastAPI:
    if upstreams is None:
        upstreams = UpstreamRegistry(_build_upstreams())
    default_id = os.getenv("DEFAULT_UPSTREAM_ID", upstreams.list()[0].id)
    if rules is None:
        rules = RuleStore(default_id)
    if cache is None:
        cache = DnsCache()
    resolver = Resolver(rules, cache, upstreams)

    if udp_host is None:
        udp_host = os.getenv("UDP_LISTEN_HOST", "0.0.0.0")
    if udp_port is None:
        udp_port = int(os.getenv("UDP_LISTEN_PORT", "5300"))
    if udp_enabled is None:
        udp_enabled = os.getenv("UDP_LISTEN_ENABLED", "1").lower() not in (
            "0", "false", "no", "off",
        )
    udp_server = UdpDnsServer(resolver, udp_host, udp_port)
    udp_state = {"listening": False}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if udp_enabled:
            try:
                await udp_server.start()
                udp_state["listening"] = True
                log.info("UDP 监听口已启动: %s", udp_server.address)
            except OSError as exc:
                # 端口被占用不该拖垮整个 Web 服务，但要在日志里说清楚
                log.error("UDP 监听口启动失败 (%s:%s): %s", udp_host, udp_port, exc)
        yield
        await udp_server.stop()
        udp_state["listening"] = False
        resolver.shutdown()

    app = FastAPI(title="内网 DNS 转发演示", version="1.1.0", lifespan=lifespan)
    app.state.rules = rules
    app.state.cache = cache
    app.state.upstreams = upstreams
    app.state.resolver = resolver
    app.state.udp_server = udp_server

    def _trial_target() -> tuple[str, int]:
        if udp_trial_target is not None:
            return udp_trial_target
        return udp_server.test_target

    # ---------------- 页面 ----------------
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    # ---------------- 上游 ----------------
    @app.get("/api/upstreams")
    async def list_upstreams() -> list[dict]:
        result = []
        loop = asyncio.get_running_loop()
        for u in upstreams.list():
            item = {"id": u.id, "label": u.label, "address": u.address}
            try:
                item["delay_seconds"] = await loop.run_in_executor(
                    None, upstreams.fetch_delay, u.id
                )
            except Exception as exc:  # 控制口不可用时不拖垮整页
                item["delay_seconds"] = None
                item["delay_error"] = str(exc)
            result.append(item)
        return result

    @app.get("/api/upstreams/{upstream_id}/delay")
    async def get_delay(upstream_id: str) -> dict:
        loop = asyncio.get_running_loop()
        try:
            delay = await loop.run_in_executor(None, upstreams.fetch_delay, upstream_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"读取上游延迟失败: {exc}") from exc
        return {"upstream_id": upstream_id, "delay_seconds": delay}

    @app.post("/api/upstreams/{upstream_id}/delay")
    async def set_delay(upstream_id: str, body: DelayBody) -> dict:
        loop = asyncio.get_running_loop()
        try:
            delay = await loop.run_in_executor(
                None, upstreams.set_delay, upstream_id, body.delay_seconds
            )
        except KeyError as exc:
            raise HTTPException(404, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(502, f"设置上游延迟失败: {exc}") from exc
        return {"upstream_id": upstream_id, "delay_seconds": delay}

    # ---------------- 规则 ----------------
    @app.get("/api/rules")
    def list_rules() -> list[dict]:
        return [
            {
                "suffix": r.suffix or "*",
                "upstream_id": r.upstream_id,
                "version": r.version,
                "is_default": r.suffix == "",
            }
            for r in rules.list_rules()
        ]

    @app.put("/api/rules")
    async def upsert_rule(body: RuleBody) -> dict:
        try:
            suffix = normalize_suffix(body.suffix)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if body.upstream_id not in upstreams.ids():
            raise HTTPException(400, f"未知上游: {body.upstream_id}")

        before = rules.snapshot()
        changed = rules.set_rule(suffix, body.upstream_id)
        evicted: list[str] = []
        if changed:
            after = rules.snapshot()
            # 只清掉"实际换了上游"的域名的缓存；上游没变的保留
            evicted = cache.evict(
                lambda e: _effective_upstream(before, e.key)
                != _effective_upstream(after, e.key)
            )
        return {
            "changed": changed,
            "evicted": evicted,
            "rules": [
                {
                    "suffix": r.suffix or "*",
                    "upstream_id": r.upstream_id,
                    "version": r.version,
                    "is_default": r.suffix == "",
                }
                for r in rules.list_rules()
            ],
        }

    @app.delete("/api/rules")
    async def delete_rule(suffix: str = Query(..., description="要删除的后缀")) -> dict:
        try:
            norm = normalize_suffix(suffix)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if norm == "":
            raise HTTPException(400, "默认规则不可删除")

        before = rules.snapshot()
        if not rules.delete_rule(norm):
            raise HTTPException(404, f"规则不存在: {suffix}")
        after = rules.snapshot()
        evicted = cache.evict(
            lambda e: _effective_upstream(before, e.key)
            != _effective_upstream(after, e.key)
        )
        return {"deleted": norm, "evicted": evicted}

    # ---------------- 缓存 ----------------
    @app.get("/api/cache")
    def list_cache() -> dict:
        import time as _time

        mono = _time.monotonic()
        return {
            "stats": cache.stats(),
            "entries": [e.to_dict(mono) for e in cache.list_entries()],
        }

    @app.delete("/api/cache")
    def clear_cache() -> dict:
        return {"cleared": cache.clear()}

    # ---------------- 试查 ----------------
    @app.get("/api/resolve")
    async def resolve(name: str = Query(..., description="要查询的域名")) -> dict:
        try:
            normalize_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return await resolver.resolve(name)

    # ---------------- UDP 监听口 ----------------
    @app.get("/api/udp/info")
    def udp_info() -> dict:
        host, port = _trial_target()
        return {
            "enabled": udp_enabled,
            "listening": udp_state["listening"],
            "listen_address": udp_server.address,
            "trial_target": f"{host}:{port}",
            "min_udp_size": MIN_UDP_SIZE,
            "server_udp_size": SERVER_UDP_SIZE,
        }

    @app.get("/api/udp/test")
    async def udp_test(
        name: str = Query(..., description="要查询的域名"),
        edns_size: int | None = Query(
            None, ge=0, le=65535, description="EDNS0 接收大小；留空表示不带 EDNS0"
        ),
    ) -> dict:
        try:
            normalize_name(name)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not udp_enabled or not udp_state["listening"]:
            raise HTTPException(503, "UDP 监听口未启用或未成功启动")
        # 0 等同于“声明 0 字节”，按协议规则会归到 512 上限
        host, port = _trial_target()
        try:
            return await udp_trial(host, port, name, edns_size)
        except UdpQueryTimeout as exc:
            raise HTTPException(504, str(exc)) from exc
        except OSError as exc:
            raise HTTPException(502, f"UDP 监听口不可达: {exc}") from exc

    return app


app = create_app()
