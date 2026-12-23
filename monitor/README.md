# DDoSPot 蜜罐健康监控

独立于攻击告警的心跳监控，解决"**蜜罐死亡与没有攻击无法区分**"的盲区。

## 背景

2026-10-05 反射洪水把 jkt01/ams01 的蜜罐容器 OOM 杀死（exit 137），当时无 restart
策略，容器死掉后**静默 6 周**才被发现——蜜罐自带的邮件告警只在"有 CN/HK 攻击"
时触发，容器死亡后一切安静，与"没有攻击"无法区分。本监控独立检查蜜罐健康状态，
异常时主动发邮件。

## 检查项与阈值

| 检查 | WARNING | CRITICAL |
|---|---|---|
| 容器 ddospot-ddospot-1 | — | 未运行 |
| dnspot+ntpot（高流量 pot）写入新鲜度 | — | 全部 >8h 无写入 |
| 任意单个 pot 写入新鲜度 | >48h 无写入 | — |
| 磁盘水位 | ≥85% | ≥92% |
| mcp-sqlite 服务（仅部署了该 unit 的节点） | 未运行 | — |

心跳原理：数据库文件（含 `-wal`）的 **mtime = 蜜罐写入心跳**，O(1) 开销，
避免对 10GB 大表做 `MAX(latest)` 全表扫描（jkt01 实测需 1~3 分钟）。
蜜罐死亡/进程卡死/磁盘写满都会导致文件停止更新，全能捕获；
只在**触发告警时**才用 SQL 查真实数据时间佐证。

## 部署

```bash
# 1. 拷贝脚本到节点
scp monitor/honeypot_monitor.py <node>:/root/Code/ddospot/monitor/

# 2. 安装定时任务（每 30 分钟）
scp monitor/ddospot-monitor.cron <node>:/tmp/
ssh <node> 'cp /tmp/ddospot-monitor.cron /etc/cron.d/ddospot-monitor && chmod 644 /etc/cron.d/ddospot-monitor'

# 3. 验证
ssh <node> 'python3 /root/Code/ddospot/monitor/honeypot_monitor.py --dry-run'   # 应秒回
ssh <node> 'python3 /root/Code/ddospot/monitor/honeypot_monitor.py --test-mail' # 发测试邮件
```

## 运行时产物

| 项 | 路径 |
|---|---|
| 定时任务 | `/etc/cron.d/ddospot-monitor`（每 30 分钟） |
| 去重状态 | `/var/lib/ddospot-monitor/state.json` |
| 日志 | `/root/Code/ddospot/monitor/monitor.log`（超 5MB 自动重置） |

## 邮件告警

- 复用 `.env` 的 `DDOSPOT_MAIL_*`（QQ SMTP SSL 465）
- 同一状态每 6 小时重报；状态升级立即告警；恢复时发 `[OK]` 通知
- 发送失败下一轮（30 分钟后）自动重试

## 依赖

- 脚本仅用 Python 标准库（sqlite3/smtplib/subprocess），节点自带 python3 即可
- 需 root（读容器状态、docker 命令、/var/lib 状态目录）
