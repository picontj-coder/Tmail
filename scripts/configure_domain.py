#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
配置 TMail v4 的自定义域名、邮箱后缀域名与 Cloudflare Email Routing 收信路由。
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
WRANGLER_PATH = ROOT_DIR / "wrangler.toml"

TOKEN = os.environ.get("CF_API_TOKEN", "").strip()
ACC = os.environ.get("CF_ACCOUNT_ID", "").strip()
DBID = os.environ.get("CF_D1_ID", "").strip()
MAIL_DOMAIN = os.environ.get("TMAIL_MAIL_DOMAIN", "yourdomain.com").strip().lower()
WEB_DOMAIN = os.environ.get("TMAIL_WEB_DOMAIN", f"mail.{MAIL_DOMAIN}").strip().lower()
WORKER_NAME = "tmail"


def api(method, path, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": "Bearer " + TOKEN}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        "https://api.cloudflare.com/client/v4" + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        return json.loads(urllib.request.urlopen(req, timeout=30).read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"success": False, "status": e.code, "err": e.read().decode("utf-8", errors="replace")}


def main():
    if not TOKEN:
        print("❌ 缺少 CF_API_TOKEN")
        sys.exit(1)

    print(f"=== 开始配置域名: 邮箱后缀 @{MAIL_DOMAIN} | 网站域名 https://{WEB_DOMAIN} ===\n")

    # 1. 更新 D1 domains 表，清理旧占位域名并写入主域名
    now = int(time.time() * 1000)
    api(
        "POST",
        f"/accounts/{ACC}/d1/database/{DBID}/query",
        {"sql": "DELETE FROM domains WHERE domain IN ('example.com','mail.example.org','tmail.placeholder');"},
    )
    ins = api(
        "POST",
        f"/accounts/{ACC}/d1/database/{DBID}/query",
        {"sql": f"INSERT OR IGNORE INTO domains (domain, is_active, note, created_at) VALUES ('{MAIL_DOMAIN}', 1, '自有主域名', {now});"},
    )
    print("1) D1 域名表更新:", "✅ 成功" if ins.get("success") else f"⚠️ {ins}")

    # 同步更新本地 wrangler.toml
    if WRANGLER_PATH.exists():
        wt = WRANGLER_PATH.read_text(encoding="utf-8")
        wt = re.sub(r'DEFAULT_DOMAINS\s*=\s*"[^"]*"', f'DEFAULT_DOMAINS = "{MAIL_DOMAIN}"', wt)
        WRANGLER_PATH.write_text(wt, encoding="utf-8")

    # 2. 查询 Cloudflare 账号下的 Zone
    zres = api("GET", f"/zones?name={MAIL_DOMAIN}")
    zones = zres.get("result") or []
    if not zones:
        print(f"2) Cloudflare Zone 检查: ⏳ 账号中暂未检测到 {MAIL_DOMAIN}（转移/添加完成后重跑即可自动绑定）")
        return

    zone = zones[0]
    zid = zone["id"]
    zstatus = zone.get("status", "unknown")
    ns = zone.get("name_servers") or []
    print(f"2) 已检测到 Zone: {MAIL_DOMAIN} (ID: {zid}, 当前状态: {zstatus}, NS: {', '.join(ns)})")

    # 3. 绑定 Worker 自定义域名
    cd = api(
        "PUT",
        f"/accounts/{ACC}/workers/domains",
        {
            "environment": "production",
            "hostname": WEB_DOMAIN,
            "service": WORKER_NAME,
            "zone_id": zid,
        },
    )
    if cd.get("success"):
        print(f"3) 绑定自定义域名 https://{WEB_DOMAIN}: ✅ 成功")
    else:
        print(f"3) 绑定自定义域名 https://{WEB_DOMAIN}: ⚠️ {json.dumps(cd, ensure_ascii=False)}")

    # 4. 尝试启用 Email Routing 并配置 Catch-all -> Worker tmail
    er_en = api("POST", f"/zones/{zid}/email/routing/enable")
    er_dns = api("POST", f"/zones/{zid}/email/routing/dns")
    er_ca = api(
        "PUT",
        f"/zones/{zid}/email/routing/rules/catch_all",
        {
            "actions": [{"type": "worker", "value": [WORKER_NAME]}],
            "enabled": True,
            "matchers": [{"type": "all"}],
            "name": "TMail Catch-all to Worker",
        },
    )
    print("4) Email Routing 启用:", "✅ 成功" if er_en.get("success") else f"ℹ️ {json.dumps(er_en, ensure_ascii=False)}")
    print("   Email Routing DNS:", "✅ 成功" if er_dns.get("success") else f"ℹ️ {json.dumps(er_dns, ensure_ascii=False)}")
    print("   Catch-all -> tmail:", "✅ 成功" if er_ca.get("success") else f"ℹ️ {json.dumps(er_ca, ensure_ascii=False)}")


if __name__ == "__main__":
    main()
