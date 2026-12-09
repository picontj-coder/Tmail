#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "   TMail v4 (自定义域名 + Workers + D1 + R2) 一键部署"
echo "=================================================="

if ! command -v node >/dev/null 2>&1; then
  echo "❌ 未检测到 Node.js，请先安装 Node.js 18+。"
  exit 1
fi

echo ""
read -r -p "🌐 请输入网站访问域名（例如 mail.yourdomain.com，直接回车则使用默认 workers.dev）: " CUSTOM_WEB_DOMAIN
read -r -p "✉️  请输入邮箱后缀域名（例如 yourdomain.com，多个用逗号分隔，直接回车保留默认占位域名）: " CUSTOM_MAIL_DOMAINS
echo ""

if [ -n "$CUSTOM_WEB_DOMAIN" ]; then
  CLEAN_WEB=$(echo "$CUSTOM_WEB_DOMAIN" | sed 's|https\?://||g; s|/.*||g; s| ||g')
  echo "✅ 将绑定网站自定义域: https://$CLEAN_WEB"
  if ! grep -q "custom_domain = true" wrangler.toml | grep -v "^#" >/dev/null 2>&1; then
    cat <<EOF >> wrangler.toml

# 自动写入的自定义网站访问域名
routes = [
  { pattern = "$CLEAN_WEB", custom_domain = true }
]
EOF
  fi
fi

if [ -n "$CUSTOM_MAIL_DOMAINS" ]; then
  CLEAN_MAIL=$(echo "$CUSTOM_MAIL_DOMAINS" | tr -d ' ')
  echo "✅ 将写入默认邮箱域名: $CLEAN_MAIL"
  sed -i.bak "s|DEFAULT_DOMAINS = \".*\"|DEFAULT_DOMAINS = \"$CLEAN_MAIL\"|g" wrangler.toml && rm -f wrangler.toml.bak
fi

echo "1/6 安装项目依赖..."
npm install

echo "2/6 检查 Cloudflare 登录状态..."
if ! npx wrangler whoami >/dev/null 2>&1; then
  npx wrangler login
fi

DB_NAME="tmail-db"
BUCKET_NAME="tmail-attachments"

echo "3/6 创建或获取 D1 数据库 ($DB_NAME)..."
CREATE_OUT=$(npx wrangler d1 create "$DB_NAME" 2>&1 || true)
DB_ID=$(echo "$CREATE_OUT" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)

if [ -z "$DB_ID" ]; then
  LIST_OUT=$(npx wrangler d1 list)
  DB_ID=$(echo "$LIST_OUT" | grep "$DB_NAME" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)
fi

if [ -z "$DB_ID" ]; then
  echo "❌ 无法自动获取 D1 database_id，请手动运行 'npx wrangler d1 list' 并填入 wrangler.toml。"
  exit 1
fi

echo "✅ D1 database_id: $DB_ID"
sed -i.bak "s/REPLACE_WITH_YOUR_D1_DATABASE_ID/$DB_ID/g" wrangler.toml && rm -f wrangler.toml.bak

echo "4/6 创建 R2 附件存储桶 ($BUCKET_NAME)..."
npx wrangler r2 bucket create "$BUCKET_NAME" 2>/dev/null || echo "ℹ️ R2 存储桶已存在，跳过创建。"

echo "5/6 初始化远程 D1 数据库表结构..."
npx wrangler d1 execute "$DB_NAME" --remote --file=./schema.sql

echo "6/6 部署 TMail v4 Worker 与手机/电脑自适应前端..."
npx wrangler deploy

echo "=================================================="
echo "🎉 TMail v4 部署完成！"
if [ -n "${CLEAN_WEB:-}" ]; then
  echo "👉 网站访问地址: https://$CLEAN_WEB（DNS 与 SSL 约 1 分钟内自动生效）"
fi
echo "👉 如需启用真实对外发信，请运行：npx wrangler secret put RESEND_API_KEY"
echo "👉 建议修改管理员初始化密钥：npx wrangler secret put ADMIN_SECRET"
echo "=================================================="
