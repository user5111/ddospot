#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DDoSPot 蜜罐健康监控（心跳 + 磁盘 + 容器）

解决的问题:
  告警邮件只在"有 CN/HK 攻击"时才发——蜜罐死亡和数据平静无法区分
  (10/5 OOM 死亡后静默 6 周才被发现)。本脚本独立检查蜜罐健康,
  异常时主动发邮件, 恢复时发恢复通知。

检查项:
  1. 容器 ddospot-ddospot-1 是否运行
  2. 各 pot 数据库写入新鲜度(文件 mtime, O(1) 避免 10GB 大表全表扫描;
     触发告警时再用 SQL MAX(latest) 佐证真实数据时间)
     - dnspot+ntpot(高流量) 全部 >8h 无写入 => CRITICAL
     - 任意单 pot >48h 无写入              => WARNING
  3. 磁盘水位 (>=92% CRITICAL, >=85% WARNING)
  4. mcp-sqlite 服务(仅 jkt01 部署了该 unit 时检查)

邮件: 复用 /root/Code/ddospot/.env 的 DDOSPOT_MAIL_* 配置(QQ SMTP)。
      同一状态 6 小时重报一次; 状态恢复到 OK 时发恢复通知。

部署: /etc/cron.d/ddospot-monitor, 每 30 分钟执行一次。
用法: honeypot_monitor.py [--dry-run|--test-mail]
"""

import argparse
import json
import os
import smtplib
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from email.header import Header
from email.mime.text import MIMEText

BASE = "/root/Code/ddospot"
DB_DIR = os.path.join(BASE, "ddospot", "db")
ENV_FILE = os.path.join(BASE, ".env")
STATE_DIR = "/var/lib/ddospot-monitor"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOG_FILE = os.path.join(BASE, "monitor", "monitor.log")

POTS = ["chargenpot", "dnspot", "ntpot", "genericpot", "ssdpot"]
BUSY_POTS = ["dnspot", "ntpot"]          # 高流量 pot: 两者同时断流 = 蜜罐死亡
CONTAINER = "ddospot-ddospot-1"
MCP_UNIT_FILE = "/etc/systemd/system/mcp-sqlite.service"

CRIT_STALE_H = 8.0      # busy pots 全部无新数据超过该小时数 => CRITICAL
WARN_STALE_H = 48.0     # 任意单 pot 无新数据超过该小时数      => WARNING
DISK_WARN_PCT = 85.0
DISK_CRIT_PCT = 92.0
RE_ALERT_H = 6.0        # 同一告警状态的最小重报间隔
LOG_MAX_BYTES = 5 * 1024 * 1024


def log(msg):
    line = "%s %s" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"), msg)
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > LOG_MAX_BYTES:
            with open(LOG_FILE, "w") as f:  # 过大则重置
                f.write(line + "\n")
        else:
            with open(LOG_FILE, "a") as f:
                f.write(line + "\n")
    except Exception:
        pass
    print(line)


def load_env():
    env = {}
    try:
        with open(ENV_FILE) as f:
            for ln in f:
                ln = ln.strip()
                if ln and not ln.startswith("#") and "=" in ln:
                    k, v = ln.split("=", 1)
                    env[k.strip()] = v.strip()
    except Exception:
        pass
    return env


def parse_ts(s):
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def db_write_time(path):
    """DB 最近一次成功写入时间(epoch): 取主文件与 -wal 文件 mtime 的较大者。
    蜜罐死亡/进程卡死/磁盘写满都会导致文件不再更新, 因此 mtime 即心跳。"""
    ts = 0.0
    for p in (path, path + "-wal"):
        try:
            ts = max(ts, os.path.getmtime(p))
        except OSError:
            pass
    return ts


def sql_confirm_latest(pot):
    """告警路径专用: SQL 查真实数据时间佐证(10GB 大库可能耗时数分钟, 只在告警时调用)。"""
    path = os.path.join(DB_DIR, pot + ".sqlite3")
    try:
        con = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=5)
        try:
            mx = con.execute("SELECT MAX(latest) FROM %s_attack" % pot).fetchone()[0]
        finally:
            con.close()
        ts = parse_ts(mx)
        return "SQL确认最后数据时间: %s" % (
            ts.strftime("%Y-%m-%d %H:%M:%S UTC") if ts else repr(mx))
    except Exception as e:
        return "SQL确认失败: %s" % e


def check_pots(now):
    """返回 {pot: (ok, stale_hours, err)}; 以数据库文件写入时间(mtime)作心跳"""
    result = {}
    for pot in POTS:
        path = os.path.join(DB_DIR, pot + ".sqlite3")
        try:
            ts = db_write_time(path)
            if ts <= 0:
                result[pot] = (False, None, "数据库文件不存在: %s" % path)
                continue
            mtime = datetime.fromtimestamp(ts, tz=timezone.utc)
            stale_h = (now - mtime).total_seconds() / 3600.0
            result[pot] = (True, round(stale_h, 2), None)
        except Exception as e:
            result[pot] = (False, None, "检查失败: %s" % e)
    return result


def check_container():
    try:
        out = subprocess.run(
            ["docker", "ps", "--filter", "name=%s" % CONTAINER,
             "--filter", "status=running", "-q"],
            capture_output=True, text=True, timeout=15)
        return bool(out.stdout.strip())
    except Exception:
        return None  # docker 命令不可用


def check_unit_active(unit):
    try:
        out = subprocess.run(["systemctl", "is-active", unit],
                             capture_output=True, text=True, timeout=15)
        return out.stdout.strip() == "active"
    except Exception:
        return None


def check_disk():
    st = os.statvfs("/")
    used_pct = 100.0 * (st.f_blocks - st.f_bfree) / float(st.f_blocks)
    free_gb = st.f_bavail * st.f_frsize / 1e9
    return used_pct, free_gb


def send_mail(env, subject, body):
    host = env.get("DDOSPOT_MAIL_HOST")
    port = int(env.get("DDOSPOT_MAIL_PORT", "465") or 465)
    user = env.get("DDOSPOT_MAIL_USERNAME")
    pwd = env.get("DDOSPOT_MAIL_PASSWORD")
    sec = env.get("DDOSPOT_MAIL_SEC", "SSL") or "SSL"
    sender = env.get("DDOSPOT_MAIL_FROM") or user
    to = [e.strip() for e in env.get("DDOSPOT_MAIL_TO", "").split(",") if e.strip()]
    if not (host and user and pwd and to):
        log("邮件配置不完整(.env 缺 DDOSPOT_MAIL_*), 无法发送")
        return False
    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = Header(subject, "utf-8")
        msg["From"] = sender
        msg["To"] = ",".join(to)
        if sec.upper() == "SSL":
            smtp = smtplib.SMTP_SSL(host, port, timeout=20)
        else:
            smtp = smtplib.SMTP(host, port, timeout=20)
            if sec.upper() == "STARTTLS":
                smtp.starttls()
        try:
            smtp.login(user, pwd)
            smtp.sendmail(sender, to, msg.as_string())
        finally:
            try:
                smtp.quit()
            except Exception:
                pass
        return True
    except Exception as e:
        log("邮件发送失败: %s" % e)
        return False


def build_report(node, now, container_ok, pots, disk_pct, disk_free_gb, findings):
    lv_name = {0: "OK", 1: "WARNING", 2: "CRITICAL"}
    lines = []
    lines.append("节点: %s    检查时间: %s UTC" % (node, now.strftime("%Y-%m-%d %H:%M:%S")))
    lines.append("")
    lines.append("== 发现的问题 ==")
    if findings:
        for lv, txt in findings:
            lines.append("  [%s] %s" % (lv_name[lv], txt))
    else:
        lines.append("  (无, 一切正常)")
    lines.append("")
    lines.append("== 详细状态 ==")
    lines.append("  容器 %s: %s" % (
        CONTAINER, {True: "运行中", False: "未运行!", None: "无法检查"}[container_ok]))
    lines.append("  磁盘: %.1f%% 已用 (剩余 %.1f GB)" % (disk_pct, disk_free_gb))
    for pot in POTS:
        ok, stale_h, err = pots[pot]
        if ok:
            lines.append("  %-11s 最后写入: %.1f 小时前" % (pot, stale_h))
        else:
            lines.append("  %-11s 异常: %s" % (pot, err))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="DDoSPot honeypot health monitor")
    ap.add_argument("--dry-run", action="store_true", help="仅打印, 不发邮件不更新状态")
    ap.add_argument("--test-mail", action="store_true", help="发送测试邮件后退出")
    args = ap.parse_args()

    env = load_env()
    node = env.get("DDOSPOT_HONEYPOT_NAME") or os.uname().nodename
    now = datetime.now(timezone.utc)

    if args.test_mail:
        ok = send_mail(env, "[ddospot-monitor][TEST] %s 监控已上线" % node,
                       "蜜罐健康监控部署成功。\n\n时间: %s UTC\n"
                       "收到本邮件说明该节点的告警链路(SMTP)工作正常。\n\n%s" % (
                           now.strftime("%Y-%m-%d %H:%M:%S"), "-" * 40))
        log("test-mail 发送结果: %s" % ("成功" if ok else "失败"))
        return 0 if ok else 1

    # ---- 采集 ----
    findings = []  # (level, text)

    container_ok = check_container()
    if container_ok is False:
        findings.append((2, "容器 %s 未在运行" % CONTAINER))
    elif container_ok is None:
        findings.append((1, "无法执行 docker 命令检查容器状态"))

    pots = check_pots(now)
    for pot in POTS:
        ok, stale_h, err = pots[pot]
        if not ok:
            findings.append((2, "%s: %s" % (pot, err)))
        elif stale_h > WARN_STALE_H:
            findings.append((1, "%s 已 %.1f 小时无写入(阈值 %.0fh); %s" % (
                pot, stale_h, WARN_STALE_H, sql_confirm_latest(pot))))

    busy_stales = [pots[p][1] for p in BUSY_POTS if pots.get(p, (False,))[0]]
    busy_stales = [s for s in busy_stales if s is not None]
    if busy_stales and min(busy_stales) > CRIT_STALE_H:
        detail = "; ".join("%s: %s" % (p, sql_confirm_latest(p)) for p in BUSY_POTS)
        findings.append((2, "高流量pot(%s)全部超过 %.0fh 无写入——蜜罐疑似死亡/停止记录 [%s]" % (
            "+".join(BUSY_POTS), CRIT_STALE_H, detail)))

    disk_pct, disk_free_gb = check_disk()
    if disk_pct >= DISK_CRIT_PCT:
        findings.append((2, "磁盘已用 %.1f%% (剩余 %.1fGB)——SQLite 将无法写入" % (disk_pct, disk_free_gb)))
    elif disk_pct >= DISK_WARN_PCT:
        findings.append((1, "磁盘已用 %.1f%% (剩余 %.1fGB)" % (disk_pct, disk_free_gb)))

    if os.path.exists(MCP_UNIT_FILE):
        active = check_unit_active("mcp-sqlite")
        if active is False:
            findings.append((1, "mcp-sqlite 服务未运行"))

    level = max([f[0] for f in findings]) if findings else 0
    lv_name = {0: "OK", 1: "WARNING", 2: "CRITICAL"}
    report = build_report(node, now, container_ok, pots, disk_pct, disk_free_gb, findings)

    # ---- 状态机/去重 ----
    state = {"level": 0, "last_sent": 0.0}
    try:
        with open(STATE_FILE) as f:
            s = json.load(f)
        if isinstance(s, dict):
            state["level"] = int(s.get("level", 0) or 0)
            state["last_sent"] = float(s.get("last_sent", 0) or 0)
    except Exception:
        pass

    prev_level = state["level"]
    last_sent = state["last_sent"]

    if args.dry_run:
        print(report)
        print("\n[dry-run] level=%s prev=%s last_sent=%.0fs ago" % (
            lv_name[level], lv_name[prev_level],
            now.timestamp() - last_sent if last_sent else -1))
        return 0

    should_send = False
    if level > 0:
        if level > prev_level:
            should_send = True                       # 状态升级, 立即告警
        elif now.timestamp() - last_sent > RE_ALERT_H * 3600:
            should_send = True                       # 周期性重报
    elif prev_level > 0:
        should_send = True                           # 恢复通知

    if should_send:
        if level == 0:
            subject = "[ddospot-monitor][OK] %s 已恢复正常" % node
            body = "之前告警的状态已恢复。\n\n" + report
        else:
            subject = "[ddospot-monitor][%s] %s 蜜罐心跳异常" % (lv_name[level], node)
            body = report + "\n\n(同状态每 %.0f 小时重报一次, 恢复后会发 OK 通知)\n" % RE_ALERT_H
        sent = send_mail(env, subject, body)
        if sent:
            state["last_sent"] = now.timestamp()
    else:
        sent = False

    state["level"] = level
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(STATE_FILE, "w") as f:
            json.dump(state, f)
    except Exception as e:
        log("状态文件写入失败: %s" % e)

    log("level=%s send=%s %s" % (lv_name[level], "是" if should_send else "否",
                                 "; ".join("%s" % t for _, t in findings) if findings else "全部正常"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
