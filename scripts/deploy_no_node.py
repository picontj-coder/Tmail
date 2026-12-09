#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TMail v4 免 Node.js 一键部署脚本 (Windows / Linux / macOS 通用，仅使用 Python 标准库)
直接通过 Cloudflare 官方 REST API 完成：
1. 生成包含前端静态页面的独立 Worker 模块 (standalone_worker.js + ui_html.js)
2. 自动创建/查询 D1 数据库 (tmail-db) 并执行 schema.sql 初始化表结构
3. 自动创建/查询 R2 存储桶 (tmail-attachments)
4. 上传并部署 TMail v4 Worker（绑定 D1、R2、环境变量与注册开关）
5. 设置每 10 分钟清理过期临时邮箱的 Cron Trigger
6. 启用 workers.dev 访问地址，或自动绑定你的 Cloudflare 自定义域名 (Custom Domain)
"""

import getpass
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
PUBLIC_HTML_PATH = ROOT_DIR / "public" / "index.html"
WORKER_JS_PATH = ROOT_DIR / "src" / "standalone_worker.js"
UI_HTML_JS_PATH = ROOT_DIR / "src" / "ui_html.js"
SCHEMA_PATH = ROOT_DIR / "schema.sql"
WRANGLER_PATH = ROOT_DIR / "wrangler.toml"

CF_API_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_ACCOUNT_ID = ""
WORKER_NAME = "tmail"
DB_NAME = "tmail-db"
BUCKET_NAME = "tmail-attachments"


def cf_request(method: str, path: str, token: str, payload=None, content_type="application/json"):
    url = f"{CF_API_BASE}{path}"
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if payload is not None:
        if isinstance(payload, (bytes, bytearray)):
            data = payload
            headers["Content-Type"] = content_type
        else:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {"success": True}
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
        except Exception:
            err_json = {"success": False, "errors": [{"message": err_body}]}
        return {"success": False, "status": e.code, "error_data": err_json}


def build_ui_module():
    html = PUBLIC_HTML_PATH.read_text(encoding="utf-8")
    js_content = f"export default {json.dumps(html, ensure_ascii=False)};\n"
    UI_HTML_JS_PATH.write_text(js_content, encoding="utf-8")


def build_multipart(fields: list):
    boundary = "----TMailDeployBoundary" + secrets.token_hex(12)
    chunks = []
    for name, filename, ctype, content in fields:
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        if filename:
            chunks.append(f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode("utf-8"))
        else:
            chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n'.encode("utf-8"))
        if ctype:
            chunks.append(f"Content-Type: {ctype}\r\n".encode("utf-8"))
        chunks.append(b"\r\n")
        if isinstance(content, str):
            chunks.append(content.encode("utf-8"))
        else:
            chunks.append(content)
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def split_sql_statements(sql_text: str) -> list:
    lines = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("--"):
            continue
        lines.append(line)
    cleaned = "\n".join(lines)
    stmts = [s.strip() for s in cleaned.split(";") if s.strip()]
    return [s + ";" for s in stmts]


def main():
    print("==========================================================")
    print("   TMail v4 免 Node.js 一键部署 (Cloudflare 官方 API 直连)")
    print("==========================================================\n")

    account_id = os.environ.get("CF_ACCOUNT_ID", "").strip()
    if not account_id:
        inp_acc = input("🆔 请输入 Cloudflare Account ID: ").strip()
        account_id = inp_acc or DEFAULT_ACCOUNT_ID

    api_token = os.environ.get("CF_API_TOKEN", "").strip()
    if not api_token:
        print("\n📌 需要在 Cloudflare 创建 API Token（仅需 30 秒）：")
        print("   打开 https://dash.cloudflare.com/profile/api-tokens -> Create Token")
        print("   选择「Edit Cloudflare Workers」模板，并确保包含 D1:Edit 与 R2 Storage:Edit 权限。")
        api_token = getpass.getpass("🔑 请粘贴 Cloudflare API Token (输入不回显，粘贴后回车): ").strip()
        if not api_token:
            api_token = input("🔑 请粘贴 Cloudflare API Token: ").strip()

    if not api_token:
        print("❌ 未提供 API Token，已退出。")
        sys.exit(1)

    web_domain = os.environ.get("TMAIL_WEB_DOMAIN")
    if web_domain is None and sys.stdin.isatty():
        web_domain = input("\n🌐 网站访问域名（例如 mail.yourdomain.com，直接回车使用默认 workers.dev）: ").strip()
    web_domain = re.sub(r"^https?://", "", (web_domain or "")).split("/")[0].strip().lower()

    mail_domains = os.environ.get("TMAIL_MAIL_DOMAINS")
    if mail_domains is None and sys.stdin.isatty():
        mail_domains = input("✉️  邮箱后缀域名（例如 yourdomain.com，多个用英文逗号分隔，直接回车使用默认）: ").strip()
    mail_domains = (mail_domains or "").replace(" ", "") or "example.com,mail.example.org,tmail.placeholder"

    allow_reg_env = os.environ.get("TMAIL_ALLOW_REG")
    if allow_reg_env is None and sys.stdin.isatty():
        ans = input("🔒 是否开启公开注册？输入 y 开启，直接回车默认关闭（首个管理员始终可注册）[y/N]: ").strip().lower()
        allow_reg = "true" if ans in ("y", "yes", "true", "1") else "false"
    else:
        allow_reg = "true" if (allow_reg_env or "false").lower() in ("y", "yes", "true", "1") else "false"

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    admin_secret = "tmail-" + secrets.token_hex(16)

    # 1. 构建内嵌 UI 模块
    print("\n[1/6] 打包前端单页应用到独立 Worker 模块...")
    build_ui_module()
    print("✅ 打包完成 (零 npm 依赖)")

    # 2. 创建或获取 D1 数据库
    print(f"\n[2/6] 检查/创建 Cloudflare D1 数据库 ({DB_NAME})...")
    d1_list = cf_request("GET", f"/accounts/{account_id}/d1/database", api_token)
    if not d1_list.get("success"):
        print(f"❌ 调用 D1 接口失败，请检查 Account ID 或 Token 权限(需 D1:Edit)：\n{json.dumps(d1_list, ensure_ascii=False, indent=2)}")
        sys.exit(1)

    db_id = None
    for item in d1_list.get("result", []) or []:
        if item.get("name") == DB_NAME:
            db_id = item.get("uuid")
            break

    if not db_id:
        created = cf_request("POST", f"/accounts/{account_id}/d1/database", api_token, {"name": DB_NAME})
        if not created.get("success"):
            print(f"❌ 创建 D1 数据库失败：\n{json.dumps(created, ensure_ascii=False, indent=2)}")
            sys.exit(1)
        db_id = created["result"]["uuid"]
        print(f"✅ 已新建 D1 数据库: {DB_NAME} ({db_id})")
    else:
        print(f"✅ 已找到现有 D1 数据库: {DB_NAME} ({db_id})")

    # 同步写入 wrangler.toml 方便日后查看
    if WRANGLER_PATH.exists():
        wt = WRANGLER_PATH.read_text(encoding="utf-8")
        wt = re.sub(r'database_id\s*=\s*"[^"]*"', f'database_id = "{db_id}"', wt)
        wt = re.sub(r'DEFAULT_DOMAINS\s*=\s*"[^"]*"', f'DEFAULT_DOMAINS = "{mail_domains}"', wt)
        wt = re.sub(r'ALLOW_REGISTRATION\s*=\s*"[^"]*"', f'ALLOW_REGISTRATION = "{allow_reg}"', wt)
        WRANGLER_PATH.write_text(wt, encoding="utf-8")

    # 3. 初始化 D1 表结构
    print("\n[3/6] 初始化 D1 数据库表结构 (schema.sql)...")
    sql_text = SCHEMA_PATH.read_text(encoding="utf-8")
    for stmt in split_sql_statements(sql_text):
        res = cf_request("POST", f"/accounts/{account_id}/d1/database/{db_id}/query", api_token, {"sql": stmt})
        if not res.get("success"):
            print(f"❌ 执行 SQL 失败: {stmt}\n{json.dumps(res, ensure_ascii=False, indent=2)}")
            sys.exit(1)
    print("✅ D1 表结构初始化完成")

    # 4. 创建或获取 R2 存储桶
    print(f"\n[4/6] 检查/创建 Cloudflare R2 附件存储桶 ({BUCKET_NAME})...")
    r2_enabled = False
    r2_check = cf_request("GET", f"/accounts/{account_id}/r2/buckets/{BUCKET_NAME}", api_token)
    if r2_check.get("success"):
        r2_enabled = True
        print(f"✅ 已找到现有 R2 存储桶: {BUCKET_NAME}")
    else:
        r2_create = cf_request("POST", f"/accounts/{account_id}/r2/buckets", api_token, {"name": BUCKET_NAME})
        if r2_create.get("success"):
            r2_enabled = True
            print(f"✅ 已新建 R2 存储桶: {BUCKET_NAME}")
        else:
            print("⚠️ 未能创建 R2 存储桶（可能账号尚未在控制台点击激活免费 R2，或 Token 未勾选 R2:Edit）。")
            print("   将继续部署核心邮件系统（无 R2 时收发正文完全正常，激活 R2 后重新运行即可挂载附件桶）。")

    # 5. 上传 Worker 脚本与绑定
    print(f"\n[5/6] 上传并部署 Cloudflare Worker ({WORKER_NAME})...")
    bindings = [
        {"type": "d1", "name": "DB", "id": db_id},
        {"type": "plain_text", "name": "APP_NAME", "text": "TMail"},
        {"type": "plain_text", "name": "ALLOW_REGISTRATION", "text": allow_reg},
        {"type": "plain_text", "name": "DEFAULT_DOMAINS", "text": mail_domains},
        {"type": "secret_text", "name": "ADMIN_SECRET", "text": admin_secret},
    ]
    if r2_enabled:
        bindings.append({"type": "r2_bucket", "name": "ATTACHMENTS", "bucket_name": BUCKET_NAME})
    if resend_key:
        bindings.append({"type": "secret_text", "name": "RESEND_API_KEY", "text": resend_key})

    metadata = {
        "main_module": "standalone_worker.js",
        "compatibility_date": "2024-11-27",
        "bindings": bindings,
        "keep_bindings": ["secret_text"],
    }

    multipart_body, multipart_ct = build_multipart(
        [
            ("metadata", None, "application/json", json.dumps(metadata)),
            ("standalone_worker.js", "standalone_worker.js", "application/javascript+module", WORKER_JS_PATH.read_text(encoding="utf-8")),
            ("ui_html.js", "ui_html.js", "application/javascript+module", UI_HTML_JS_PATH.read_text(encoding="utf-8")),
        ]
    )

    up_res = cf_request(
        "PUT",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}",
        api_token,
        payload=multipart_body,
        content_type=multipart_ct,
    )
    if not up_res.get("success"):
        print(f"❌ 部署 Worker 失败：\n{json.dumps(up_res, ensure_ascii=False, indent=2)}")
        sys.exit(1)
    print(f"✅ Worker ({WORKER_NAME}) 部署成功！")

    # 配置 Cron 定时清理触发器
    cf_request(
        "PUT",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}/schedules",
        api_token,
        [{"cron": "*/10 * * * *"}],
    )

    # 6. 开启 workers.dev 子域 & 绑定自定义域名
    print("\n[6/6] 配置访问域名...")
    cf_request(
        "POST",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}/subdomain",
        api_token,
        {"enabled": True},
    )
    sub_info = cf_request("GET", f"/accounts/{account_id}/workers/subdomain", api_token)
    workers_dev_url = ""
    if sub_info.get("success") and sub_info.get("result", {}).get("subdomain"):
        sub = sub_info["result"]["subdomain"]
        workers_dev_url = f"https://{WORKER_NAME}.{sub}.workers.dev"

    custom_url = ""
    if web_domain:
        zones = cf_request("GET", "/zones?per_page=50", api_token)
        matched_zone = None
        if zones.get("success"):
            for z in zones.get("result", []) or []:
                zname = z.get("name", "").lower()
                if web_domain == zname or web_domain.endswith("." + zname):
                    matched_zone = z
                    break
        if matched_zone:
            dom_res = cf_request(
                "PUT",
                f"/accounts/{account_id}/workers/domains",
                api_token,
                {
                    "environment": "production",
                    "hostname": web_domain,
                    "service": WORKER_NAME,
                    "zone_id": matched_zone["id"],
                },
            )
            if dom_res.get("success"):
                custom_url = f"https://{web_domain}"
                print(f"✅ 已绑定自定义域名: {custom_url}")
            else:
                print(f"⚠️ 自定义域名绑定提示: {json.dumps(dom_res, ensure_ascii=False)}")
        else:
            print(f"⚠️ 在当前 Cloudflare 账号下未找到与 {web_domain} 匹配的托管域名，已使用默认 workers.dev 地址。")

    print("\n==========================================================")
    print("🎉 TMail v4 云端部署全部完成！")
    if custom_url:
        print(f"🌐 网站访问地址: {custom_url}")
    if workers_dev_url:
        print(f"🌐 默认访问地址: {workers_dev_url}")
    print(f"🔒 公开注册开关: {'开启' if allow_reg == 'true' else '已关闭（创建首个管理员账号后自动锁定）'}")
    print(f"🔑 备用管理员密钥 (ADMIN_SECRET): {admin_secret}")
    print("==========================================================")


if __name__ == "__main__":
    main()
