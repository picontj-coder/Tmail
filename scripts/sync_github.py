#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TMail v4 免 Git 一键同步到 GitHub 脚本 (仅使用 Python 标准库 + GitHub 官方 REST API)
自动对敏感字段脱敏，创建/复用仓库，并将全部项目源码与部署指南以单次整洁提交推送到 main 分支。
"""
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parent.parent

INCLUDE_FILES = [
    "部署与复用完整指南.md",
    "README.md",
    "deploy.bat",
    "preview.bat",
    "schema.sql",
    "wrangler.toml",
    "package.json",
    "public/index.html",
    "scripts/deploy_no_node.py",
    "scripts/local_preview.py",
    "scripts/configure_domain.py",
    "scripts/sync_github.py",
    "scripts/deploy.ps1",
    "scripts/deploy.sh",
    "src/standalone_worker.js",
    "src/index.js",
    "src/emailHandler.js",
    "src/utils.js",
]


def gh_api(method: str, path: str, token: str, payload=None):
    url = f"https://api.github.com{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "TMail-Sync-Script",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"message": raw}


def read_sanitized(rel: str) -> str:
    text = (SRC_ROOT / rel).read_text(encoding="utf-8")
    if rel == "wrangler.toml":
        text = re.sub(r'database_id\s*=\s*"[^"]*"', 'database_id = "REPLACE_WITH_YOUR_D1_DATABASE_ID"', text)
        text = re.sub(r'DEFAULT_DOMAINS\s*=\s*"[^"]*"', 'DEFAULT_DOMAINS = "yourdomain.com"', text)
    elif rel == "scripts/deploy_no_node.py":
        text = re.sub(r'DEFAULT_ACCOUNT_ID\s*=\s*"[^"]*"', 'DEFAULT_ACCOUNT_ID = ""', text)
        text = text.replace('f"🆔 Cloudflare Account ID [直接回车默认 {DEFAULT_ACCOUNT_ID}]: "', '"🆔 请输入 Cloudflare Account ID: "')
    elif rel == "scripts/configure_domain.py":
        text = re.sub(r'os\.environ\.get\("CF_ACCOUNT_ID",\s*"[^"]*"\)', 'os.environ.get("CF_ACCOUNT_ID", "")', text)
        text = re.sub(r'os\.environ\.get\("CF_D1_ID",\s*"[^"]*"\)', 'os.environ.get("CF_D1_ID", "")', text)
        text = re.sub(r'os\.environ\.get\("TMAIL_MAIL_DOMAIN",\s*"[^"]*"\)', 'os.environ.get("TMAIL_MAIL_DOMAIN", "yourdomain.com")', text)
    return text


def main():
    token = os.environ.get("GH_TOKEN", "").strip()
    repo_name = os.environ.get("GH_REPO", "tmail-cf-v4").strip()
    is_private = os.environ.get("GH_PRIVATE", "true").strip().lower() not in ("false", "0", "no", "public")

    if not token:
        print("❌ 缺少环境变量 GH_TOKEN")
        sys.exit(1)

    code, me = gh_api("GET", "/user", token)
    if code != 200 or not me.get("login"):
        print(f"❌ GitHub Token 验证失败 (HTTP {code}): {me}")
        sys.exit(1)
    owner = me["login"]
    print(f"✅ 已登录 GitHub 账号: {owner}")

    # 检查或创建仓库
    code, repo = gh_api("GET", f"/repos/{owner}/{repo_name}", token)
    if code == 404:
        code, repo = gh_api(
            "POST",
            "/user/repos",
            token,
            {
                "name": repo_name,
                "description": "TMail v4 - Cloudflare Workers + D1 + R2 + Resend 全功能云端邮箱系统（免 Node.js 一键部署）",
                "private": is_private,
                "auto_init": True,
            },
        )
        if code not in (200, 201):
            print(f"❌ 创建仓库失败 (HTTP {code}): {repo}")
            sys.exit(1)
        print(f"✅ 已新建{'私有' if is_private else '公开'}仓库: {repo['html_url']}")
    elif code == 200:
        print(f"✅ 已找到现有仓库: {repo['html_url']}")
    else:
        print(f"❌ 查询仓库失败 (HTTP {code}): {repo}")
        sys.exit(1)

    branch = repo.get("default_branch") or "main"

    # 获取当前分支最新 commit（如果是空仓库则先通过 Contents API 初始化 README）
    code, ref = gh_api("GET", f"/repos/{owner}/{repo_name}/git/ref/heads/{branch}", token)
    if code != 200:
        b64 = base64.b64encode(read_sanitized("README.md").encode("utf-8")).decode("ascii")
        c2, r2 = gh_api(
            "PUT",
            f"/repos/{owner}/{repo_name}/contents/README.md",
            token,
            {"message": "init: initialize repository", "content": b64, "branch": branch},
        )
        if c2 not in (200, 201):
            print(f"❌ 初始化空仓库失败 (HTTP {c2}): {r2}")
            sys.exit(1)
        code, ref = gh_api("GET", f"/repos/{owner}/{repo_name}/git/ref/heads/{branch}", token)

    parent_sha = ref["object"]["sha"]
    _, parent_commit = gh_api("GET", f"/repos/{owner}/{repo_name}/git/commits/{parent_sha}", token)
    base_tree_sha = parent_commit["tree"]["sha"]

    # 创建 blobs 并组装 tree
    tree_items = []
    for rel in INCLUDE_FILES:
        if not (SRC_ROOT / rel).exists():
            continue
        content = read_sanitized(rel)
        # 安全扫描：禁止推送任何未脱敏密钥
        if re.search(r'(cfat_[A-Za-z0-9]{10,}|re_[A-Za-z0-9_]{16,}|ghp_[A-Za-z0-9]{20,})', content):
            raise RuntimeError(f"安全拦截：{rel} 中疑似包含未脱敏密钥")
        bcode, blob = gh_api(
            "POST",
            f"/repos/{owner}/{repo_name}/git/blobs",
            token,
            {"content": content, "encoding": "utf-8"},
        )
        if bcode != 201:
            print(f"❌ 上传文件 {rel} 失败 (HTTP {bcode}): {blob}")
            sys.exit(1)
        tree_items.append({"path": rel, "mode": "100644", "type": "blob", "sha": blob["sha"]})
        print(f"  ↑ {rel}")

    tcode, new_tree = gh_api(
        "POST",
        f"/repos/{owner}/{repo_name}/git/trees",
        token,
        {"base_tree": base_tree_sha, "tree": tree_items},
    )
    if tcode != 201:
        print(f"❌ 创建 Git Tree 失败 (HTTP {tcode}): {new_tree}")
        sys.exit(1)

    ccode, new_commit = gh_api(
        "POST",
        f"/repos/{owner}/{repo_name}/git/commits",
        token,
        {
            "message": "feat: sync TMail v4 complete reusable project & Cloudflare deployment guide",
            "tree": new_tree["sha"],
            "parents": [parent_sha],
        },
    )
    if ccode != 201:
        print(f"❌ 创建 Commit 失败 (HTTP {ccode}): {new_commit}")
        sys.exit(1)

    ucode, upd = gh_api(
        "PATCH",
        f"/repos/{owner}/{repo_name}/git/refs/heads/{branch}",
        token,
        {"sha": new_commit["sha"], "force": False},
    )
    if ucode != 200:
        print(f"❌ 更新分支 {branch} 失败 (HTTP {ucode}): {upd}")
        sys.exit(1)

    print(f"\n🎉 全部 {len(tree_items)} 个脱敏文件已成功同步到 GitHub！")
    print(f"🔗 仓库地址: https://github.com/{owner}/{repo_name}")


if __name__ == "__main__":
    main()
