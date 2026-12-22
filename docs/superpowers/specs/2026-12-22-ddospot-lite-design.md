# DDoSPot Lite 设计文档

日期: 2026-12-22
状态: 待审查
仓库: 新建独立仓库 `user5111/ddospot-lite`（非 fork；本文档暂存于全量版仓库，建仓时迁入）

## 1. 背景与意图

全量版 ddospot 事故调查（见全量版仓库 `notes/incident-2026-12-oom-disk.md`）确认：
DNS/NTP 蜜罐把响应 BLOB 按攻击会话行重复存储（占库容 92-97%），无保留期，
黑名单查询全量加载 ORM 实体导致 OOM，容器曾停摆 2 个月无人察觉。

Lite 版的定位：**攻击事件监测 + 受害者态势感知**——回答"哪个 IP、何时、
被什么手法、打了多少包、放大有多严重"。取证分析不是 lite 的目标，
响应原文取证能力保留在旧节点继续运行的全量版中。

## 2. 目标 / 非目标 / 反目标

**目标**
- 只实现 DNS(53/udp+tcp) 与 NTP(123/udp) 两个反射放大蜜罐，行为与全量版一致
  （照常应答以吸引攻击者，达到阈值后停止应答但继续计数）
- 元数据-only 存储：两表结构（sources + attack），无 BLOB，单行事件 ~50 字节
- 单进程、无 ORM、无队列线程，内存有界，长期运行不 OOM
- Docker 镜像精简（目标 <200MB），GitHub Actions CI/CD：测试→构建→GHCR→SSH 部署到新节点
- 数据可被 MCP 只读 SQL 服务消费（沿用 sources/attack 查询习惯）

**非目标**
- 不做取证（不存任何响应/请求原文）
- 不做告警（无邮件/webhook）、无黑名单文件、无 hpfeeds、无交互式控制台
- 不做 chargen/generic/ssdp
- 不迁移/不触碰旧节点（ams01/jkt01/hkg01）的全量版与旧库
- 不保证与全量版 schema 完全兼容（无 domains 表、无 BLOB 列，MCP 模板需微调）

**反目标（做成这样即失败）**
- 存储再次无界增长（必须有保留期机制）
- 内存随运行时长无界增长（会话表必须 TTL 淘汰）
- 蜜罐被当作真实放大器滥用（阈值停应答机制必须保留）
- 部署后停摆无人察觉（restart 策略 + 内存上限从第一天就有；监控告警为运维建议项）

## 3. 方案选择（对话中已确认）

| 决策点 | 备选 | 选择 | 理由 |
|---|---|---|---|
| 存储结构 | 三表+去重BLOB / **两表元数据** / 单表全反规范化 | 两表元数据 | 核心只需"谁被打"；域名字段属战役取证，砍掉；单表会重复 GeoIP 字符串且丢失受害者档案 |
| 域名信息 | 保留 domains 表 / 内联域名 / **只留 dns_type** | 只留 dns_type | 用户确认不需要域名档案；手法(ANY/TXT)+响应大小已表达攻击严重度 |
| 代码基础 | fork 剥离 / **新仓库复用协议层** / asyncio 重写 | 新仓库+复用协议编解码 | DNS 复用 Twisted 处理器剥离版；**NTP 现版是 socketserver 多线程实现，仅复用其包编解码器（NTPMode3/6/7Packet 等），传输层新写 Twisted DatagramProtocol**（见 §7）；重写编解码风险大，其余全部剥离 |
| 持久化 | SQLAlchemy ORM / **裸 sqlite3** | 裸 sqlite3 | ORM identity map 是 OOM 温床；元数据写入简单，无需 ORM |
| 并发模型 | 队列+DB线程 / **reactor 单线程批量写** | 单线程批量写 | 元数据批量写入毫秒级，WAL 下不阻塞；消除队列积压/线程竞态 |
| 部署 | 替换旧节点 / **新节点** | 新节点 | 用户决定；旧全量版保留取证能力，端口不冲突 |

## 4. 架构

```
Twisted reactor（单进程单线程）
 ├─ DNS 协议处理器（复用全量版 dns.py 剥离版，Twisted）
 ├─ NTP 协议处理器（新写 Twisted DatagramProtocol，包装复用的 NTP 包编解码器；
 │    不复用全量版 socketserver/ThreadedUDPServer——它会重新引入线程）
 ├─ 内存会话表 {key → session}，key=(src_ip, 域名, 类型) / (src_ip, mode)
 │    空闲 > session_interval 即结算淘汰（内存有界）
 ├─ 定时器 callLater：每 flush_interval 批量落库（单事务）
 ├─ 定时器：每日保留期清理 + incremental_vacuum
 └─ GeoIP：本地 mmdb 查询（仅新 IP 首次出现时查一次，进程内 LRU 缓存）
```

- 崩溃丢失 ≤ flush_interval 的缓冲事件，监测场景可接受
- 会话键省略 dns_cls（实际流量全为 IN；与全量版的微小差异，有意简化）
- 无 `schedule` 库（全量版全局调度器竞态 bug 的根源），定时全用 reactor.callLater
- 日志：logging 轮转文件（10MB×3）+ stdout（docker logs 可见）；无其他输出通道

## 5. 数据模型（最终形态，用户已确认）

每 pot 一个独立 SQLite 文件（WAL，synchronous=NORMAL），沿用 `<pot>_` 前缀命名。

```sql
-- DNS: data/dnspot.sqlite3
CREATE TABLE dnspot_sources (
  src_ip       INTEGER PRIMARY KEY,  -- 被伪造的源 IP = 疑似受害者（整数存储）
  first_seen   TEXT NOT NULL,        -- 首次出现时间
  last_seen    TEXT NOT NULL,        -- 最近出现时间（flush 时更新）
  country_code TEXT,                 -- GeoIP 国家码
  asn          INTEGER,              -- GeoIP ASN
  asn_org      TEXT                  -- GeoIP 组织名
);
CREATE TABLE dnspot_attack (
  id            INTEGER PRIMARY KEY, -- rowid，每次攻击会话一行
  src_id        INTEGER NOT NULL REFERENCES dnspot_sources(src_ip),
  dns_type      TEXT NOT NULL,       -- 查询手法: ANY/TXT/A/UNKNOWN(n)…
  start         TEXT NOT NULL,       -- 会话开始（距上次 > session_interval 算新会话）
  latest        TEXT NOT NULL,       -- 会话内最后一包时间
  count         INTEGER NOT NULL DEFAULT 1,  -- 会话包数（超过阈值后继续计数）
  request_size  INTEGER,             -- 首包请求字节数
  response_size INTEGER              -- 首次响应字节数（放大倍数=两者相除，查询时算）
);
CREATE INDEX idx_dnspot_attack_src   ON dnspot_attack(src_id);
CREATE INDEX idx_dnspot_attack_start ON dnspot_attack(start);

-- NTP: data/ntpot.sqlite3（同构，向量列为 mode）
CREATE TABLE ntpot_sources (…同上…);
CREATE TABLE ntpot_attack (
  id            INTEGER PRIMARY KEY,
  src_id        INTEGER NOT NULL REFERENCES ntpot_sources(src_ip),
  mode          INTEGER NOT NULL,    -- 7=monlist 放大, 3=普通查询, 其他原样记录
  start TEXT, latest TEXT, count INTEGER, request_size INTEGER, response_size INTEGER
);
CREATE INDEX idx_ntpot_attack_src   ON ntpot_attack(src_id);
CREATE INDEX idx_ntpot_attack_start ON ntpot_attack(start);
```

字段语义备忘：
- 域名仍参与内存会话判定与上游转发，但**不落库**
- DNS 大小取会话内首个成功响应（与全量版"只记录首次响应"语义一致，不存内容只存长度）
- NTP monlist 响应本地构造，大小即构造长度
- 时间格式沿用全量版 `YYYY-MM-DD HH:MM:SS.ffffff` 字符串（MCP SQL 模板兼容）

**保留期**：attack 行保留 180 天（可配置），sources 永久；每日清理一次
（DELETE + PRAGMA incremental_vacuum）。元数据体量下平时 <1MB/天，
极端活动 ~20MB/天，180 天上限 ~3.6GB 极端值、实际远小于此。

## 6. 业务逻辑

```
收到包 → 解析 key
 ├─ 会话表无 key / 已空闲超时 → 结算旧会话(若有)，开新会话
 │    缓冲: 新 IP 则 GeoIP 查询 + sources INSERT OR IGNORE；attack INSERT(count=1, sizes)
 ├─ 会话存活 → count++、latest=now（仅内存，标记脏）
 ├─ count ≤ request_threshold(默认10) → 正常应答（第10包仍应答，与全量版一致）
 │    DNS: 转发上游(8.8.8.8/8.8.4.4, 可配)；version.bind 返回假 BIND 版本
 │    NTP: mode 7 回 monlist 放大响应，其余按全量版逻辑
 │  count > threshold → 不应答、继续计数（受害者仍被打，事件要完整）
 └─ 每 flush_interval(默认60s)：脏会话 + 新源/新会话 单事务批量写入
会话结算: 空闲 > session_interval(默认5min) → 最终 flush 后从内存淘汰
```

与全量版的行为差异（有意为之）：
- 无 alerter/hpfeeds 钩子、无黑名单 dump、无 stats 全表扫描
- 启动不从 DB 恢复会话表（冷启动=空表；旧会话自然超时，新包开新会话——
  避免全量版启动全表 GROUP BY 的慢路径；代价是重启瞬间可能把延续攻击记为新会话，可接受）

## 7. 代码复用与剥离

从全量版复制后剥离（保留协议正确性，删除其余）：
- `pots/dns/dns.py`：保留 messageReceived/转发/应答/阈值逻辑；
  删除 db_params 中 response BLOB、alerter/hpfeeds、req_cache 队列投递 → 改为会话表+缓冲
- `pots/ntp/ntp.py` 的**包编解码器**（NTPMode3/6/7Packet 等，约 580 行，与传输无关）：
  原样复用。**不复用**其 NTPServer/ThreadedNTPServer（socketserver 线程模型，
  与单线程架构冲突）——NTP 传输/会话/阈值层新写 Twisted DatagramProtocol，
  行为对照全量版 handler 逻辑（含 monlist 分片、mode 3 应答字段）
- `core/geoip.py`：保留 ensure_dbs（mmdb 下载）+ GeoIPResolver，简化
- 不复用：dbbase/potloader/blacklist/alerter/console/spf/genpot/utils 大部分、SQLAlchemy 模型

新写（薄层）：
- `store.py`：裸 sqlite3 封装（建表/WAL/批量 flush/保留期清理）
- `sessions.py`：内存会话表（TTL 淘汰、脏标记）
- `ntp_protocol.py`：Twisted DatagramProtocol + NTP 会话/阈值集成
- `config.py`：单 INI 配置 + 环境变量覆盖（节点名等）
- `main.py`：装配 reactor、两个协议工厂、定时器

预计新写代码 < 1200 行，另复用 NTP 编解码 ~580 行 + DNS 协议剥离版 ~250 行。

## 8. 配置

单文件 `config.ini`（随镜像提供默认值，volume 可覆盖）+ 环境变量覆盖：
- `[dns]` upstream、threshold、session_interval
- `[ntp]` threshold、session_interval，以及**响应构造参数——从全量版 ntpot.conf
  原样搬运、默认值保持一致**（保证放大倍数与全量版可比）：
  - `[monlist]` local_address=10.0.2.15、generate_random=true、peers_num=10
  - `[NTP]` leap=1、precision=-13、root_delay=0x0196、dispersion=0x500、
    reference_id=178.79.153.207、timestamp_offset=4.123
- `[storage]` flush_interval、retention_days(180)、data_dir
- `[geoip]` mmdb 路径/下载源
- 环境变量：`DDOSPOT_NODE_NAME`（日志标识）、其余按需覆盖

## 9. Docker

- 基础镜像 `python:3.12-slim-bookworm`（musl 编译风险规避；目标镜像 <200MB）
- 依赖仅：Twisted、geoip2（+maxminddb）；无 SQLAlchemy/schedule/colorama/tabulate/hpfeeds
- 非 root 用户运行 + `cap_add: NET_BIND_SERVICE`（绑定 53/123）
- `.dockerignore` 从第一天存在（排除 data/ logs/ .git/ tests/ 等——全量版事故教训）
- compose：`restart: unless-stopped`、`mem_limit: 512m`、`memswap_limit: 512m`
- volumes：`./data:/app/data`（sqlite+mmdb）、`./logs:/app/logs`
- healthcheck：TCP 连 127.0.0.1:53（DNS 同时监听 TCP）
- 部署目录约定：`/opt/ddospot-lite`（新节点）

## 10. CI/CD（GitHub Actions）

仓库 `user5111/ddospot-lite`，单分支 master（沿用开发者工作流）。

```
push/master 或 workflow_dispatch:
  job test:   pytest（会话/存储/阈值/清理逻辑，内存 sqlite）
  job build:  needs test → docker build → push ghcr.io/user5111/ddospot-lite:{latest,sha}
  job deploy: needs build → SSH 到节点 → docker compose pull && up -d → 健康检查
```

- Secrets：`DEPLOY_HOST`、`DEPLOY_PORT`、`DEPLOY_USER`、`DEPLOY_SSH_KEY`；
  GHCR 用 GITHUB_TOKEN（packages:write）
- **新节点尚未指定**：deploy job 先以 workflow_dispatch 手动触发 + secrets 占位，
  节点就绪后填入即可自动部署；不阻塞开发
- 部署失败/容器退出要有可见性：deploy job 末尾验证容器 running + healthcheck，
  失败则 job 红（GitHub 通知）

## 11. 测试策略

- pytest 单测：会话生命周期（新建/延续/超时淘汰）、阈值停应答但继续计数、
  批量 flush 事务性、保留期清理、GeoIP 降级（mmdb 缺失不崩溃）
- 协议冒烟：构造 DNS/NTP 请求包直打处理器，断言应答与入库行
- CI 全量跑；本地 `pytest` 即可复现

## 12. 运维备注（不属于 lite 代码）

- 新节点需另部署 MCP 只读服务（复用 jkt01 的 mcp-sqlite 方案，指向新库；
  instructions 按新 schema 更新：无 domains/BLOB 列）
- 建议节点级监控：磁盘/内存/容器存活告警（全量版停摆 2 个月的教训）
- 旧节点全量版的热修复回流 git 是独立待办，与 lite 无关

## 13. 留给实现者的决策

- 协议层剥离的具体切分与文件组织
- 会话表/缓冲的具体数据结构与 LRU 参数
- mmdb 下载源与失败重试细节（沿用全量版 Loyalsoldier/geoip 源）
- healthcheck 探针实现细节
- 测试夹具与用例组织

## 14. 已定的关键默认值（我的判断，可否决）

- 仓库名 ddospot-lite；部署目录 /opt/ddospot-lite
- retention_days=180、flush_interval=60s、session_interval=5min、request_threshold=10
- 冷启动不恢复会话表
- python:3.12-slim 基础镜像；mem_limit 512m
- DNS 保留 TCP 监听与 version.bind 假应答

**Builder check 后的三项修订（2026-12-22，均为我的判断）：**
1. NTP 复用范围修正：全量版 NTP 是 socketserver 多线程实现，仅包编解码器可复用；
   传输/会话层新写 Twisted DatagramProtocol（维持已确认的单线程架构），工作量相应上调
2. NTP 响应构造参数（monlist peers_num/generate_random/local_address + mode3 各字段）
   从全量版原样搬入 config.ini，默认值一致——保证放大倍数指标与全量版可比
3. 阈值边界以全量版为准：第 10 包仍应答、第 11 包起静默（原伪代码差一包，已修正）