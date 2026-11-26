# 内网 DNS 转发演示（FastAPI + dnslib）

一个面向运维场景的 DNS 转发小工具：网页上维护 **后缀 → 上游** 规则，试查 A 记录，
页面展示应答地址或 NXDOMAIN、命中的上游以及缓存命中情况。另有一个 **UDP 监听口**
承接真实 DNS 查询，与网页试查共用同一套后缀路由与缓存。配套两个**可在线调整答复延迟**
的本地 mock 上游，一条 `docker compose up` 即可启动整套环境。

## 功能与语义

| 需求 | 实现方式 |
| --- | --- |
| 最长后缀匹配选上游 | `RuleStore.match()`，空后缀 `*` 为默认规则，始终兜底 |
| TTL 缓存地址 | A 记录取应答 RR 的最小 TTL（RFC 2181），惰性过期 |
| TTL 缓存 NXDOMAIN | 取权威区 SOA 的 MINIMUM（且不超过 SOA 自身 TTL，RFC 2308）；无 SOA 时兜底 30s；NODATA 同样否定缓存 |
| 改规则只清受影响缓存 | 比对改动前后每个缓存域名的**有效上游**，只剔除真正换了上游的条目 |
| 等待期间可改规则、可查别的域名 | 阻塞 UDP 查询放线程池（`run_in_executor`），事件循环不阻塞 |
| 等待期间规则变过（含改回原样）则丢弃旧回包 | 每个后缀带单调递增版本号；回包后 `is_stale()` 校验，陈旧即丢弃并按现行规则重查，且绝不写缓存 |
| 可调答复延迟的本地上游 | mock 上游带 HTTP 控制口 `GET/POST /delay`，页面直接调 |
| UDP 监听口 | `udp_server.py`，接收「只有一个问题 + IN A」的查询；与网页试查共用 Resolver/缓存 |
| 经 UDP 试查 | 页面填 EDNS0 接收大小，发真实 UDP 查询，展示应答码、地址、TTL、TC |
| UDP 应答裁剪 | 上限 = EDNS0 声明值（未声明或 <512 按 512）；整组 A 装不下则置 TC 且省去整组 |

### 陈旧回包判定（关键设计）

每条规则后缀持有一个 **version**，仅当该后缀的上游**真实变更**时 +1（新建、改上游、
删除均算；指向同一上游的重复保存不产生任何变化）。删除后缀时保留版本墓碑，
删了又建回版本继续递增。查询发出时记录 `(命中后缀, version)`，回包后：

1. 该后缀已不存在或版本对不上 → 陈旧；
2. 重新做最长匹配，命中的后缀变了（中途插入/删除了更长规则）→ 陈旧。

因此"改到 B 又改回 A"时版本号已递增，A 的旧回包照样作废，保证结果只来自现行规则。

## UDP 监听口语义

默认监听 `0.0.0.0:5300/udp`（compose 中映射为宿主 `5353/udp`），可用
`UDP_LISTEN_ENABLED` / `UDP_LISTEN_HOST` / `UDP_LISTEN_PORT` 调整。

- **只接受**：`opcode=QUERY`、`QDCOUNT=1`、`QTYPE=A`、`QCLASS=IN` 的请求；
  多问题/非 QUERY 回 `FORMERR`，非 A 或非 IN 回 `NOTIMP`，头部不完整的包直接丢弃。
- **应答**：带回请求的 ID 与那个问题；正常应答 `RA=1`。
- **缓存共用**：与网页试查是同一个缓存，任一入口回源后另一入口可直接命中；
  命中时回包 TTL 用**缓存剩余 TTL**；否定应答的 SOA TTL 取否定缓存剩余时间。
- **NXDOMAIN 带 SOA**：上游回了带 SOA 的 NXDOMAIN 时，UDP 回包把这条 SOA 放进
  权威区（owner / mname / rname / 五个计数字段原样保留），TTL 用否定缓存剩余时间。
- **超时**：上游超时或链路错误回 `SERVFAIL`，**错误结果不入缓存**。
- **大小上限**：请求 EDNS0 声明的 UDP 大小即上限；未声明或声明 `<512` 时按 512。
  整组 A 记录装不下时置 **TC=1** 并**省去该组**（绝不只发一部分），
  缓存里始终是完整结果——网页试查、以及 EDNS0 声明足够大的 UDP 客户端仍能拿到完整地址。
  请求带 EDNS0 时回包也带 OPT。

### 经 UDP 试查（页面）

页面「UDP 监听口试查」区填写域名与 EDNS0 接收大小（留空 = 不带 EDNS0），
后端真发一个 UDP 查询给监听口，展示：应答码、A 地址、TTL、TC 标志、问题回显、ID 是否一致、
是否带 OPT、报文大小。`GET /api/udp/test?name=...&edns_size=...` 为对应 API。

## 目录结构

```
dns_forwarder/
  main.py        FastAPI 入口（页面 + 规则/上游/缓存/解析 API + UDP 监听口生命周期）
  rules.py       规则表：最长匹配、版本号、陈旧判定
  cache.py       TTL 缓存（正向 + 否定 + SOA）、惰性过期、精确剔除
  resolver.py    异步解析编排：线程池查询、陈旧丢弃重查
  dns_query.py   dnslib UDP 查询、RCODE/TTL/SOA 解析
  udp_server.py  UDP 监听口：协议校验、共享缓存、EDNS0 上限与 TC 裁剪、网页试查
  upstream.py    上游注册表与延迟控制口客户端
  static/index.html  单页前端（无构建步骤）
mock_upstream/
  server.py      mock DNS 上游（dnslib）+ HTTP 延迟控制口
tests/           pytest 用例（规则/缓存/TTL/陈旧丢弃/精确清缓存/API/UDP 监听口）
docker-compose.yml
Dockerfile
```

## 启动

### Docker Compose（推荐）

```bash
docker compose up --build
# 页面：http://localhost:8000
# 本台 UDP 监听口：localhost:5353/udp
# 上游 A 控制口：localhost:8301 ，上游 B：localhost:8302
# 上游 DNS（可选调试）：A=localhost:5301/udp，B=localhost:5302/udp
```

试查示例（完整应答 >512 字节的域名）：

```bash
# 不声明 EDNS0 -> 512 上限，装不下整组 -> 回包 TC=1、无 A 记录
dig @localhost -p 5353 big.mock.internal A
# 声明 1232 -> 拿到完整 30 条 A
dig @localhost -p 5353 big.mock.internal A +bufsize=1232
```

### 本地直接运行

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# 两个 mock 上游（各开一个终端）
UPSTREAM_ID=upstream-a IP_BASE=10  python -m mock_upstream.server
UPSTREAM_ID=upstream-b IP_BASE=172 python -m mock_upstream.server

# Web 服务 + UDP 监听口（第三个终端）
UPSTREAM1_HOST=127.0.0.1 UPSTREAM1_DNS_PORT=53 UPSTREAM1_CONTROL_PORT=8080 \
UPSTREAM2_HOST=127.0.0.1 UPSTREAM2_DNS_PORT=53 UPSTREAM2_CONTROL_PORT=8080 \
UDP_LISTEN_PORT=5300 \
uvicorn dns_forwarder.main:app --port 8000
```

> 本地裸跑时两个上游不能占用同一组端口，可用 `DNS_PORT` / `CONTROL_PORT`
> 环境变量错开，并相应调整 Web 侧的 `UPSTREAM*_*_PORT`。

## 页面操作说明

1. **上游与延迟**：给 upstream-a / upstream-b 设置答复延迟（0–30 秒，支持小数）；
2. **后缀规则**：输入后缀（留空表示默认规则）选择上游后保存，可删除非默认规则，
   保存后提示本次精确清除了哪些域名的缓存；
3. **试查 A 记录**：普通域名返回 A 记录，`nx.` 开头的域名 mock 上游回 NXDOMAIN。
   结果区显示状态、地址、命中上游与后缀、缓存命中/回源、TTL 与剩余时间、耗时，
   以及等待期间被丢弃的陈旧回包数量；
4. **UDP 监听口试查**：填域名 + EDNS0 接收大小，查看应答码、地址、TTL、TC；
   试查域名 `big.mock.internal` 的完整应答超过 512 字节，可直观看到 TC 截断；
5. **缓存**：每 3 秒自动刷新，展示 TTL 倒计时进度条，可手动清空。

> mock 上游约定：`nx.` 前缀回 NXDOMAIN（带 SOA），`big.` 前缀回 30 条 A
> （完整应答约 700 字节，条数可用 `BIG_ANSWER_COUNT` 调整），其余回 1 条 A。

## HTTP API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/upstreams` | 上游列表及当前延迟 |
| GET/POST | `/api/upstreams/{id}/delay` | 读取/设置答复延迟 |
| GET | `/api/rules` | 规则列表（含版本号） |
| PUT | `/api/rules` | 新增/修改规则，返回精确剔除的缓存域名 |
| DELETE | `/api/rules?suffix=` | 删除非默认规则 |
| GET | `/api/resolve?name=` | 试查 A 记录（走缓存/上游） |
| GET | `/api/udp/info` | UDP 监听口地址、试查目标、尺寸常量 |
| GET | `/api/udp/test?name=&edns_size=` | 真发 UDP 查询经监听口试查 |
| GET | `/api/cache` | 缓存条目与统计 |
| DELETE | `/api/cache` | 清空缓存 |

## 测试

```bash
pip install pytest httpx
pytest
```

重点用例：

- `test_stale_reply_discarded_when_rule_changes_midflight`：在途改规则，旧回包丢弃、按新规则重查；
- `test_change_back_still_discards_old_reply`：改过去又改回，旧回包仍作废；
- `test_longer_suffix_inserted_midflight`：在途插入更长后缀规则触发重选上游；
- `test_concurrent_queries_and_edits_do_not_block_each_other`：慢查询在途时 API 不阻塞；
- `test_rule_change_evicts_only_affected_domains`：只清实际换了上游的域名缓存；
- `test_nxdomain_cached_with_soa_minimum_ttl`：NXDOMAIN 按 SOA MINIMUM 否定缓存；
- `test_udp_and_web_share_cache_both_directions`：UDP 与网页试查双向共用缓存；
- `test_udp_hit_uses_remaining_ttl`：命中时 TTL 取缓存剩余值；
- `test_udp_nxdomain_keeps_soa_with_negative_ttl`：NXDOMAIN 回包保留 SOA，TTL 为否定缓存剩余时间；
- `test_upstream_timeout_returns_servfail_and_is_not_cached`：超时回 SERVFAIL 且不入缓存；
- `test_truncation_sets_tc_and_drops_whole_group`：装不下整组时置 TC 并省去整组；
- `test_web_trial_still_gets_full_result_after_truncation`：TC 截断不影响网页拿到完整结果。

