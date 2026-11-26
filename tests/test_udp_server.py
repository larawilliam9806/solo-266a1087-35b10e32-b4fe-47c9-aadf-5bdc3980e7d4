"""UDP 监听口测试：协议校验、缓存共享、TTL、SOA、TC 截断、SERVFAIL。"""
from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest
from dnslib import CLASS, QTYPE, RCODE, DNSQuestion, DNSRecord, EDNS0

from dns_forwarder.cache import DnsCache
from dns_forwarder.main import create_app
from dns_forwarder.resolver import Resolver
from dns_forwarder.rules import RuleStore
from dns_forwarder.udp_server import (
    MIN_UDP_SIZE,
    UdpDnsServer,
    build_answer_response,
    edns_payload_size,
    effective_udp_limit,
)
from dns_forwarder.upstream import Upstream, UpstreamRegistry

from .fakes import FakeUpstream


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def harness():
    port_a, port_b = _free_port(), _free_port()
    fake_a = FakeUpstream("127.0.0.1", port_a, ip_base=10)
    fake_b = FakeUpstream("127.0.0.1", port_b, ip_base=172)
    registry = UpstreamRegistry(
        [
            Upstream("upstream-a", "A", "127.0.0.1", port_a, 1),
            Upstream("upstream-b", "B", "127.0.0.1", port_b, 2),
        ]
    )
    rules = RuleStore("upstream-a")
    cache = DnsCache()
    resolver = Resolver(rules, cache, registry, query_timeout=0.5)
    yield fake_a, fake_b, rules, cache, resolver, registry
    resolver.shutdown()
    fake_a.stop()
    fake_b.stop()


class UdpClient:
    """极简 UDP 客户端：直接和监听口对话。"""

    def __init__(self, port: int, timeout: float = 5.0):
        self.addr = ("127.0.0.1", port)
        self.timeout = timeout

    def ask(self, packet: bytes) -> bytes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(packet, self.addr)
            data, _ = sock.recvfrom(65535)
            return data
        finally:
            sock.close()

    def ask_record(self, request: DNSRecord) -> DNSRecord:
        return DNSRecord.parse(self.ask(request.pack()))


@pytest.fixture()
def udp_server(harness):
    _, _, _, _, resolver, _ = harness
    port = _free_port()
    server = UdpDnsServer(resolver, "127.0.0.1", port)
    # 后台事件循环：UDP 端点要在一个持续运行的 loop 上
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    asyncio.run_coroutine_threadsafe(server.start(), loop).result(5)
    yield server
    asyncio.run_coroutine_threadsafe(server.stop(), loop).result(5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=5)
    loop.close()


def _request(name: str, qtype=QTYPE.A, qclass=CLASS.IN, qid: int = 4242,
             edns: int | None = None) -> DNSRecord:
    r = DNSRecord()
    r.header.id = qid
    r.header.rd = 1
    r.add_question(DNSQuestion(name, qtype, qclass))
    if edns is not None:
        r.add_ar(EDNS0(udp_len=edns))
    return r


# ---------------------------------------------------------------------------
# 基本协议
# ---------------------------------------------------------------------------
def test_udp_answers_a_with_request_id_and_question(harness, udp_server):
    fake_a, *_ = harness
    client = UdpClient(udp_server.bound_port)
    req = _request("git.corp.local", qid=0xBEEF)

    resp = client.ask_record(req)

    assert resp.header.id == 0xBEEF
    assert resp.header.qr == 1
    assert resp.header.rcode == RCODE.NOERROR
    assert len(resp.questions) == 1
    assert str(resp.q.qname) == "git.corp.local."
    assert resp.q.qtype == QTYPE.A and resp.q.qclass == CLASS.IN
    assert [str(rr.rdata) for rr in resp.rr] == ["10.0.0.1"]
    assert fake_a.query_count == 1


def test_udp_rejects_multiple_questions(harness, udp_server):
    client = UdpClient(udp_server.bound_port)
    req = _request("a.corp.local", qid=7)
    req.add_question(DNSQuestion("b.corp.local", QTYPE.A))
    resp = client.ask_record(req)
    assert resp.header.id == 7
    assert resp.header.rcode == RCODE.FORMERR


def test_udp_rejects_non_a_and_non_in(harness, udp_server):
    client = UdpClient(udp_server.bound_port)
    resp = client.ask_record(_request("a.corp.local", qtype=QTYPE.AAAA))
    assert resp.header.rcode == RCODE.NOTIMP
    resp = client.ask_record(_request("a.corp.local", qclass=CLASS.CH))
    assert resp.header.rcode == RCODE.NOTIMP


def test_udp_ignores_garbage_short_packet(harness, udp_server):
    client = UdpClient(udp_server.bound_port, timeout=0.4)
    with pytest.raises(socket.timeout):
        client.ask(b"\x00\x01")


# ---------------------------------------------------------------------------
# 与网页试查共享缓存
# ---------------------------------------------------------------------------
def test_udp_and_web_share_cache_both_directions(harness, udp_server):
    fake_a, _, _, cache, resolver, _ = harness
    client = UdpClient(udp_server.bound_port)

    # 1) 网页回源，UDP 命中
    import asyncio

    web = asyncio.run(resolver.resolve("shared.corp.local"))
    assert web["cached_hit"] is False and fake_a.query_count == 1
    resp = client.ask_record(_request("shared.corp.local"))
    assert [str(rr.rdata) for rr in resp.rr] == ["10.0.0.1"]
    assert fake_a.query_count == 1  # 没再回源
    assert cache.get("shared.corp.local") is not None

    # 2) UDP 回源，网页命中
    client.ask_record(_request("udp-first.corp.local"))
    assert fake_a.query_count == 2
    web2 = asyncio.run(resolver.resolve("udp-first.corp.local"))
    assert web2["cached_hit"] is True
    assert web2["addresses"] == ["10.0.0.2"]
    assert fake_a.query_count == 2


def test_udp_suffix_routing_uses_rules(harness, udp_server):
    fake_a, fake_b, rules, *_ = harness
    rules.set_rule("corp.local", "upstream-b")
    client = UdpClient(udp_server.bound_port)

    resp = client.ask_record(_request("host.corp.local"))
    assert [str(rr.rdata) for rr in resp.rr] == ["172.0.0.1"]
    assert fake_a.query_count == 0 and fake_b.query_count == 1


def test_udp_hit_uses_remaining_ttl(harness, udp_server):
    fake_a, _, _, cache, resolver, _ = harness
    client = UdpClient(udp_server.bound_port)
    import asyncio

    asyncio.run(resolver.resolve("ttl.corp.local"))  # 回源 TTL=60
    time.sleep(1.2)
    resp = client.ask_record(_request("ttl.corp.local"))
    assert fake_a.query_count == 1
    ttl = int(resp.rr[0].ttl)
    assert 58 <= ttl < 60, ttl


# ---------------------------------------------------------------------------
# 否定应答
# ---------------------------------------------------------------------------
def test_udp_nxdomain_keeps_soa_with_negative_ttl(harness, udp_server):
    fake_a, _, _, _, resolver, _ = harness
    fake_a.nx_on_calls.add(1)
    client = UdpClient(udp_server.bound_port)
    import asyncio

    # 网页先回源，走否定缓存
    web = asyncio.run(resolver.resolve("nx.corp.local"))
    assert web["status"] == "NXDOMAIN" and web["soa"]["zone"] == "mock.internal"
    time.sleep(1.1)

    resp = client.ask_record(_request("nx.corp.local"))
    assert resp.header.rcode == RCODE.NXDOMAIN
    assert resp.rr == []
    soa = [rr for rr in resp.auth if rr.rtype == QTYPE.SOA]
    assert len(soa) == 1
    # TTL 取否定缓存的剩余时间（原始 minimum=30）
    assert 28 <= int(soa[0].ttl) < 30, int(soa[0].ttl)
    assert str(soa[0].rname) == "mock.internal."
    assert fake_a.query_count == 1


def test_udp_nxdomain_from_udp_is_visible_to_web_cache(harness, udp_server):
    fake_a, _, _, cache, resolver, _ = harness
    fake_a.nx_on_calls.add(1)
    client = UdpClient(udp_server.bound_port)
    import asyncio

    resp = client.ask_record(_request("nx.other.local"))
    assert resp.header.rcode == RCODE.NXDOMAIN
    web = asyncio.run(resolver.resolve("nx.other.local"))
    assert web["cached_hit"] is True and web["status"] == "NXDOMAIN"
    assert fake_a.query_count == 1


# ---------------------------------------------------------------------------
# 超时 / SERVFAIL / 不入缓存
# ---------------------------------------------------------------------------
def test_upstream_timeout_returns_servfail_and_is_not_cached(harness, udp_server):
    fake_a, _, _, cache, _, _ = harness
    fake_a.blackhole = True
    client = UdpClient(udp_server.bound_port)

    resp = client.ask_record(_request("slow.corp.local"))
    assert resp.header.rcode == RCODE.SERVFAIL
    assert resp.rr == []
    assert cache.get("slow.corp.local") is None

    # 上游恢复后能正常回源，说明缓存里没有错误条目
    fake_a.blackhole = False
    resp2 = client.ask_record(_request("slow.corp.local"))
    assert resp2.header.rcode == RCODE.NOERROR
    # 黑洞期间那次查询也计入了上游的序号，所以这里是第 2 次答复的地址
    assert [str(rr.rdata) for rr in resp2.rr] == ["10.0.0.2"]
    assert cache.get("slow.corp.local") is not None


# ---------------------------------------------------------------------------
# EDNS0 与 TC 截断
# ---------------------------------------------------------------------------
def test_effective_udp_limit_rules():
    assert effective_udp_limit(_request("a.test")) == MIN_UDP_SIZE
    assert effective_udp_limit(_request("a.test", edns=0)) == MIN_UDP_SIZE
    assert effective_udp_limit(_request("a.test", edns=100)) == MIN_UDP_SIZE
    assert effective_udp_limit(_request("a.test", edns=512)) == 512
    assert effective_udp_limit(_request("a.test", edns=1232)) == 1232
    assert edns_payload_size(_request("a.test")) is None


def test_truncation_sets_tc_and_drops_whole_group(harness, udp_server):
    fake_a, _, _, cache, resolver, _ = harness
    client = UdpClient(udp_server.bound_port)
    import asyncio

    # 网页回源拿到完整 30 条 A，缓存完整
    web = asyncio.run(resolver.resolve("big.mock.internal"))
    assert web["status"] == "OK" and len(web["addresses"]) == 30
    assert fake_a.query_count == 1

    # 不声明 EDNS0：512 上限装不下整组 -> TC=1，且不给出部分 A 记录
    resp = client.ask_record(_request("big.mock.internal"))
    assert resp.header.tc == 1
    assert resp.header.rcode == RCODE.NOERROR
    assert resp.rr == []
    assert len(resp.questions) == 1
    assert fake_a.query_count == 1  # 缓存命中，未回源

    # 声明 1232：整组装得下，完整返回
    resp_big = client.ask_record(_request("big.mock.internal", edns=1232))
    assert resp_big.header.tc == 0
    assert len(resp_big.rr) == 30
    assert fake_a.query_count == 1


def test_web_trial_still_gets_full_result_after_truncation(harness, udp_server):
    fake_a, _, _, cache, resolver, _ = harness
    client = UdpClient(udp_server.bound_port)
    client.ask_record(_request("big.mock.internal"))  # UDP 先回源（TC 回包）

    import asyncio

    web = asyncio.run(resolver.resolve("big.mock.internal"))
    assert web["status"] == "OK"
    assert len(web["addresses"]) == 30
    assert web["cached_hit"] is True


def test_response_never_exceeds_declared_size(harness, udp_server):
    _, _, _, _, resolver, _ = harness
    import asyncio

    asyncio.run(resolver.resolve("big.mock.internal"))
    cached = resolver.cache.get("big.mock.internal")
    for size in (512, 600, 800, 1232):
        req = _request("big.mock.internal", edns=size)
        data = build_answer_response(req, cached.to_dict())
        assert len(data) <= max(size, MIN_UDP_SIZE)


def test_small_edns_that_fits_after_dropping_opt_keeps_answers(harness, udp_server):
    """只差 OPT 那段字节时，应丢掉 OPT 保住整组答案，而不是误置 TC。"""
    fake_a, _, _, _, resolver, _ = harness
    client = UdpClient(udp_server.bound_port)
    import asyncio

    asyncio.run(resolver.resolve("big.mock.internal"))
    # 答案本身 515 字节、带 OPT 时 526 字节；声明 520 时去掉 OPT 正好装得下
    resp = client.ask_record(_request("big.mock.internal", edns=520))
    assert resp.header.tc == 0
    assert len(resp.rr) == 30
    assert not any(rr.rtype == QTYPE.OPT for rr in resp.ar)
    assert fake_a.query_count == 1


def test_udp_response_includes_opt_when_request_has_edns0(harness, udp_server):
    client = UdpClient(udp_server.bound_port)
    resp = client.ask_record(_request("opt.corp.local", edns=1232))
    assert any(rr.rtype == QTYPE.OPT for rr in resp.ar)

    resp2 = client.ask_record(_request("opt2.corp.local"))
    assert not any(rr.rtype == QTYPE.OPT for rr in resp2.ar)


# ---------------------------------------------------------------------------
# Web 端试查 API（经 UDP 监听口）
# ---------------------------------------------------------------------------
@pytest.fixture()
def api_app(harness):
    fake_a, fake_b, _, _, _, registry = harness
    port = _free_port()
    app = create_app(
        upstreams=registry,
        udp_host="127.0.0.1",
        udp_port=port,
        udp_enabled=True,
        udp_trial_target=("127.0.0.1", port),
    )
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        yield client, fake_a
    app.state.resolver.shutdown()


def test_udp_test_endpoint_reports_rcode_addresses_ttl_tc(api_app):
    client, fake_a = api_app
    r = client.get("/api/udp/test", params={"name": "big.mock.internal"})
    assert r.status_code == 200
    body = r.json()
    assert body["rcode"] == "NOERROR"
    assert body["tc"] is True
    assert body["addresses"] == []
    assert body["ttls"] == []
    assert body["response_bytes"] <= 512

    r2 = client.get(
        "/api/udp/test", params={"name": "big.mock.internal", "edns_size": 1232}
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["tc"] is False
    assert len(body2["addresses"]) == 30
    assert body2["ttls"] and all(t == 60 for t in body2["ttls"])
    # 第二次是缓存命中
    assert fake_a.query_count == 1


def test_udp_test_endpoint_reports_nxdomain_soa(api_app):
    client, fake_a = api_app
    fake_a.nx_on_calls.add(1)
    r = client.get("/api/udp/test", params={"name": "nx.mock.internal"})
    body = r.json()
    assert body["rcode"] == "NXDOMAIN"
    assert body["soa"]["zone"] == "mock.internal"
    assert body["soa"]["ttl"] == 30


def test_udp_test_endpoint_servfail_on_timeout(api_app):
    client, fake_a = api_app
    fake_a.blackhole = True
    r = client.get("/api/udp/test", params={"name": "dead.mock.internal"})
    assert r.status_code == 200
    assert r.json()["rcode"] == "SERVFAIL"


def test_udp_info_endpoint(api_app):
    client, _ = api_app
    body = client.get("/api/udp/info").json()
    assert body["enabled"] is True
    assert body["listening"] is True
    assert body["min_udp_size"] == 512
    assert body["trial_target"].startswith("127.0.0.1:")


def test_udp_test_endpoint_503_when_disabled():
    from fastapi.testclient import TestClient

    app = create_app(
        upstreams=UpstreamRegistry(
            [Upstream("upstream-a", "A", "127.0.0.1", 1, 2)]
        ),
        udp_enabled=False,
    )
    with TestClient(app) as client:
        assert client.get("/api/udp/info").json()["enabled"] is False
        r = client.get("/api/udp/test", params={"name": "x.test"})
        assert r.status_code == 503
    app.state.resolver.shutdown()
