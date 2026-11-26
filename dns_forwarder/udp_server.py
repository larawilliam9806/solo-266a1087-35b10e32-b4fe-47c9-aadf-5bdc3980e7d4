"""UDP 监听口：接收「只有一个问题、类型 IN A」的查询。

设计要点：
- 与网页试查共用同一个 ``Resolver``（同一后缀路由 + 同一 TTL 缓存），
  任一入口回源后另一入口都能命中；
- 应答带上请求的 ID 与原问题；
- 缓存命中时各记录 TTL 用缓存剩余时间；否定应答的 SOA TTL 同样取
  否定缓存的剩余时间；
- 应答大小上限 = 请求 EDNS0 声明的 UDP 大小，未声明或小于 512 时按 512；
- A 记录整组装不下时置 TC 并整组省去（绝不是只发一部分），
  缓存本身始终保持完整结果；
- 上游超时/链路错误 -> SERVFAIL，且错误不会进入缓存。
"""
from __future__ import annotations

import asyncio
import logging
import random
import struct
import time
from dataclasses import dataclass, field

from dnslib import (
    A,
    CLASS,
    QTYPE,
    RCODE,
    RR,
    SOA,
    DNSHeader,
    DNSQuestion,
    DNSRecord,
    EDNS0,
)

from .models import normalize_name
from .resolver import Resolver

log = logging.getLogger("dns_forwarder.udp")

# 自己在 OPT 里宣告的接收能力（只影响客户端，不限制应答大小）
SERVER_UDP_SIZE = 4096
# 未声明 EDNS0 时的传统 UDP 载荷上限（RFC 1035）
MIN_UDP_SIZE = 512


class UdpQueryTimeout(Exception):
    """自测查询等待监听口回包超时。"""


# ---------------------------------------------------------------------------
# EDNS0 / 应答构造
# ---------------------------------------------------------------------------
def edns_payload_size(request: DNSRecord) -> int | None:
    """取请求 EDNS0 OPT 里声明的 UDP 载荷大小；没有 OPT 返回 None。"""
    for rr in request.ar:
        if rr.rtype == QTYPE.OPT:
            try:
                return int(rr.rclass)
            except (TypeError, ValueError):
                return None
    return None


def has_edns0(request: DNSRecord) -> bool:
    return any(rr.rtype == QTYPE.OPT for rr in request.ar)


def effective_udp_limit(request: DNSRecord) -> int:
    """应答字节上限：EDNS0 声明值，未声明或 <512 时按 512。"""
    size = edns_payload_size(request)
    if size is None or size < MIN_UDP_SIZE:
        return MIN_UDP_SIZE
    return min(size, 65535)


def _base_reply(request: DNSRecord, rcode: int) -> DNSRecord:
    """带请求 ID 与原问题（第一个问题）的骨架应答。"""
    header = DNSHeader(
        id=request.header.id,
        qr=1,
        opcode=request.header.opcode,
        aa=0,
        tc=0,
        rd=request.header.rd,
        ra=1,
        rcode=rcode,
    )
    question = None
    if request.questions:
        q0 = request.questions[0]
        # 复制一份，避免与请求对象共享
        question = DNSQuestion(q0.qname, q0.qtype, q0.qclass)
    return DNSRecord(header, q=question)


def _finalize(resp: DNSRecord, request: DNSRecord) -> bytes:
    """按请求声明的 EDNS0 大小裁剪并打包。

    裁剪顺序（尽量保住最有价值的部分）：
    1. 超限先去掉可选的回包 OPT —— OPT 不属于答案，去掉不改变语义；
    2. 仍超限且整组 A 记录装不下：置 TC 并删掉**整组**（不是只发一部分）；
    3. 仍超限：置 TC 并省去权威区的 SOA。
    """
    if has_edns0(request):
        resp.add_ar(EDNS0(udp_len=SERVER_UDP_SIZE))

    limit = effective_udp_limit(request)
    data = resp.pack()
    if len(data) <= limit:
        return data

    if resp.ar:
        # OPT 是可选附加段，先丢掉它，也许答案本身装得下
        resp.ar = []
        data = resp.pack()
        if len(data) <= limit:
            return data

    if resp.rr:
        resp.rr = []
        resp.header.tc = 1
        data = resp.pack()
        if len(data) <= limit:
            return data

    if resp.auth:
        resp.auth = []
        resp.header.tc = 1
        data = resp.pack()
    return data


def _answer_ttl(result: dict) -> int:
    """缓存命中用剩余 TTL，回源用上游 TTL。"""
    if result.get("cached_hit"):
        value = result.get("remaining_ttl", 0)
    else:
        value = result.get("ttl", 0)
    return max(0, int(value or 0))


# SOA 的 TTL 同样取「否定缓存剩余时间」，与 A 记录命中时用剩余 TTL 保持一致；
# 回源时 result["ttl"] 就是按 SOA 算出的否定缓存 TTL。
_soa_ttl = _answer_ttl


def _soa_rr(soa: dict, ttl: int) -> RR:
    times = tuple(int(t) for t in soa.get("times", (0, 0, 0, 0, 0)))
    return RR(
        soa["zone"],
        QTYPE.SOA,
        ttl=ttl,
        rdata=SOA(soa["mname"], soa["rname"], times),
    )


def build_answer_response(request: DNSRecord, result: dict) -> bytes:
    """把 Resolver 的结果编码成 UDP 应答报文。"""
    status = result.get("status")
    rcode = {
        "OK": RCODE.NOERROR,
        "NODATA": RCODE.NOERROR,
        "NXDOMAIN": RCODE.NXDOMAIN,
    }.get(status, RCODE.SERVFAIL)

    resp = _base_reply(request, rcode)
    qname = request.questions[0].qname if request.questions else None

    if status == "OK" and qname is not None:
        ttl = _answer_ttl(result)
        for address in result.get("addresses") or []:
            resp.add_answer(
                RR(qname, QTYPE.A, rclass=CLASS.IN, ttl=ttl, rdata=A(address))
            )
    elif status in ("NXDOMAIN", "NODATA"):
        soa = result.get("soa")
        if soa:
            resp.add_auth(_soa_rr(soa, _soa_ttl(result)))

    return _finalize(resp, request)


def build_error_response(request: DNSRecord, rcode: int) -> bytes:
    """校验失败/上游错误时的错误应答（仍带回 ID 与问题）。"""
    return _finalize(_base_reply(request, rcode), request)


# ---------------------------------------------------------------------------
# 结果解析（供网页"经 UDP 试查"展示）
# ---------------------------------------------------------------------------
def describe_response(data: bytes, request: DNSRecord) -> dict:
    """解析监听口回包，提取运维关心的应答码、地址、TTL、TC。"""
    resp = DNSRecord.parse(data)
    answers = [rr for rr in resp.rr if rr.rtype == QTYPE.A]
    ttls = [int(rr.ttl) for rr in answers]
    soa_out = None
    for rr in resp.auth:
        if rr.rtype == QTYPE.SOA:
            soa_out = {
                "zone": str(rr.rname).rstrip("."),
                "ttl": int(rr.ttl),
                "mname": str(rr.rdata.mname).rstrip("."),
                "rname": str(rr.rdata.rname).rstrip("."),
                "minimum": int(rr.rdata.times[4]),
            }
            break

    has_opt = False
    for rr in resp.ar:
        if rr.rtype == QTYPE.OPT:
            has_opt = True
            break

    return {
        "request_id": request.header.id,
        "response_id": resp.header.id,
        "question": {
            "name": str(resp.q.qname).rstrip(".") if resp.questions else None,
            "qtype": QTYPE.get(resp.q.qtype) if resp.questions else None,
            "qclass": CLASS.get(resp.q.qclass) if resp.questions else None,
        },
        "rcode": RCODE.get(resp.header.rcode),
        "tc": bool(resp.header.tc),
        "addresses": [str(rr.rdata) for rr in answers],
        "ttls": ttls,
        "ttl": min(ttls) if ttls else None,
        "soa": soa_out,
        "edns0": has_opt,  # 回包是否带 OPT
        "response_bytes": len(data),
        "effective_limit": effective_udp_limit(request),
    }


# ---------------------------------------------------------------------------
# 异步 UDP 服务
# ---------------------------------------------------------------------------
@dataclass
class UdpDnsServer:
    resolver: Resolver
    host: str = "0.0.0.0"
    port: int = 5300

    _transport: asyncio.DatagramTransport | None = field(default=None, init=False)
    _tasks: set[asyncio.Task] = field(default_factory=set, init=False)
    bound_port: int | None = field(default=None, init=False)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpProtocol(self),
            local_addr=(self.host, self.port),
        )
        self._transport = transport
        sockname = transport.get_extra_info("sockname")
        self.bound_port = int(sockname[1]) if sockname else self.port

    async def stop(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    @property
    def address(self) -> str:
        return f"{self.host}:{self.bound_port if self.bound_port is not None else self.port}"

    @property
    def test_target(self) -> tuple[str, int]:
        """网页自测时实际连接的地址（0.0.0.0 之类换成回环地址）。"""
        host = self.host
        if host in ("", "0.0.0.0"):
            host = "127.0.0.1"
        elif host == "::":
            host = "::1"
        port = self.bound_port if self.bound_port is not None else self.port
        return host, int(port)

    # ---------- 报文处理 ----------
    async def handle(self, data: bytes, addr) -> None:
        if len(data) < 12:
            return  # 连头部都不完整，无法知道 ID，丢弃

        try:
            request = DNSRecord.parse(data)
        except Exception:
            # 解析失败但能读到 ID：回 FORMERR
            req_id = struct.unpack("!H", data[:2])[0]
            header = DNSHeader(id=req_id, qr=1, opcode=0, aa=0, rd=0, ra=1,
                               rcode=RCODE.FORMERR)
            self._send(DNSRecord(header).pack(), addr)
            return

        if request.header.qr:
            return  # 收到了一个应答，忽略

        if request.header.opcode != 0:
            self._send(build_error_response(request, RCODE.NOTIMP), addr)
            return

        if len(request.questions) != 1:
            self._send(build_error_response(request, RCODE.FORMERR), addr)
            return

        q = request.questions[0]
        if int(q.qtype) != QTYPE.A or int(q.qclass) != CLASS.IN:
            self._send(build_error_response(request, RCODE.NOTIMP), addr)
            return

        try:
            result = await self.resolver.resolve(str(q.qname))
        except Exception:
            # 域名非法、上游配置缺失等一律按 SERVFAIL 回，绝不入缓存
            self._send(build_error_response(request, RCODE.SERVFAIL), addr)
            return

        self._send(build_answer_response(request, result), addr)

    def _send(self, data: bytes, addr) -> None:
        if self._transport is not None:
            try:
                self._transport.sendto(data, addr)
            except OSError:
                pass


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: UdpDnsServer):
        self.server = server

    def connection_made(self, transport) -> None:
        self.server._transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        task = asyncio.get_running_loop().create_task(self.server.handle(data, addr))
        self.server._tasks.add(task)
        task.add_done_callback(self._task_done)

    def _task_done(self, task: asyncio.Task) -> None:
        self.server._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            log.warning("处理 UDP 查询时出错: %r", exc)

    def error_received(self, exc: Exception) -> None:
        log.debug("UDP 套接字错误: %r", exc)


# ---------------------------------------------------------------------------
# 网页「经 UDP 监听口试查」
# ---------------------------------------------------------------------------
class _TrialProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future):
        self.future = future

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def udp_trial(
    host: str,
    port: int,
    name: str,
    edns_size: int | None = None,
    timeout: float = 15.0,
) -> dict:
    """向 UDP 监听口发一次真实查询，并解析回包用于页面展示。"""
    qname = normalize_name(name)
    request = DNSRecord()
    request.header.id = random.randint(0, 65535)
    request.header.rd = 1
    request.add_question(DNSQuestion(qname, QTYPE.A))
    if edns_size is not None:
        request.add_ar(EDNS0(udp_len=int(edns_size)))

    started = time.monotonic()
    loop = asyncio.get_running_loop()
    future: asyncio.Future = loop.create_future()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _TrialProtocol(future), remote_addr=(host, port)
    )
    try:
        transport.sendto(request.pack())
        try:
            data = await asyncio.wait_for(future, timeout)
        except asyncio.TimeoutError as exc:
            raise UdpQueryTimeout(
                f"等待 UDP 监听口回包超时（{timeout}s）"
            ) from exc
    finally:
        transport.close()

    described = describe_response(data, request)
    described.update(
        {
            "name": qname,
            "edns_size": edns_size,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    )
    # 页面更关心的字段放前面并不重要；这里额外给出服务端地址便于排查
    described["server"] = f"{host}:{port}"
    return described
