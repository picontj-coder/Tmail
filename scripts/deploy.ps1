#Requires -Version 5.1
$ErrorActionPreference = "Stop"

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "   TMail v4 (自定义域名 + Workers + D1 + R2) 一键部署" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# 0. 检查 Node.js
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "❌ 未检测到 Node.js，请先安装 Node.js 18+ (https://nodejs.org)。" -ForegroundColor Red
    exit 1
}
$nodeVer = (& node -v)
Write-Host "✅ Node.js 版本: $nodeVer" -ForegroundColor Green

Write-Host ""
$CustomWebDomain = Read-Host "🌐 请输入网站访问域名（例如 mail.yourdomain.com，直接回车则使用默认 workers.dev）"
$CustomMailDomains = Read-Host "✉️  请输入邮箱后缀域名（例如 yourdomain.com，多个用英文逗号分隔，直接回车保留默认占位域名）"
$AllowRegInput = Read-Host "🔒 是否允许公开注册新用户？输入 y 开启，直接回车默认关闭（首个管理员始终可注册）[y/N]"
Write-Host ""

$WranglerPath = Join-Path $ProjectRoot "wrangler.toml"
$WranglerContent = Get-Content $WranglerPath -Raw -Encoding UTF8

# 配置网站自定义域名
$CleanWeb = ""
if (-not [string]::IsNullOrWhiteSpace($CustomWebDomain)) {
    $CleanWeb = ($CustomWebDomain -replace '^https?://', '' -replace '/.*$', '' -replace '\s+', '').Trim()
    Write-Host "✅ 将绑定网站自定义域: https://$CleanWeb" -ForegroundColor Green
    if ($WranglerContent -notmatch '(?m)^\s*routes\s*=') {
        $RouteBlock = "`r`n# 自动写入的自定义网站访问域名`r`nroutes = [`r`n  { pattern = `"$CleanWeb`", custom_domain = true }`r`n]`r`n"
        $WranglerContent += $RouteBlock
    } else {
        $WranglerContent = [regex]::Replace($WranglerContent, 'pattern\s*=\s*"[^"]+"', "pattern = `"$CleanWeb`"")
    }
}

# 配置邮箱后缀域名
if (-not [string]::IsNullOrWhiteSpace($CustomMailDomains)) {
    $CleanMail = ($CustomMailDomains -replace '\s+', '').Trim()
    Write-Host "✅ 将写入默认邮箱域名: $CleanMail" -ForegroundColor Green
    $WranglerContent = [regex]::Replace($WranglerContent, 'DEFAULT_DOMAINS\s*=\s*"[^"]*"', "DEFAULT_DOMAINS = `"$CleanMail`"")
}

# 配置公开注册开关
$AllowRegVal = if ($AllowRegInput -match '^(y|yes|true|1)$') { "true" } else { "false" }
Write-Host "✅ 默认公开注册状态: $(if ($AllowRegVal -eq 'true') { '开启' } else { '关闭（仅首个管理员可注册，后台可随时切换）' })" -ForegroundColor Green
if ($WranglerContent -match 'ALLOW_REGISTRATION\s*=') {
    $WranglerContent = [regex]::Replace($WranglerContent, 'ALLOW_REGISTRATION\s*=\s*"[^"]*"', "ALLOW_REGISTRATION = `"$AllowRegVal`"")
}

# 生成随机强 ADMIN_SECRET（如果是默认值则自动替换）
if ($WranglerContent -match 'ADMIN_SECRET\s*=\s*"tmail-admin-2026"') {
    $RandomBytes = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($RandomBytes)
    $NewSecret = "tmail-" + (($RandomBytes | ForEach-Object { $_.ToString("x2") }) -join '')
    $WranglerContent = $WranglerContent -replace 'ADMIN_SECRET\s*=\s*"tmail-admin-2026"', "ADMIN_SECRET = `"$NewSecret`""
    Write-Host "🔑 已自动生成随机管理员密钥 (ADMIN_SECRET): $NewSecret" -ForegroundColor Yellow
}

Set-Content -Path $WranglerPath -Value $WranglerContent -Encoding UTF8

# 1. 安装依赖
Write-Host "`n[1/6] 安装项目依赖..." -ForegroundColor Cyan
& npm install
if ($LASTEXITCODE -ne 0) { throw "npm install 失败" }

# 2. 检查 Cloudflare 登录状态
Write-Host "`n[2/6] 检查 Cloudflare 登录状态..." -ForegroundColor Cyan
$ErrorActionPreference = "Continue"
& npx wrangler whoami *> $null
$WhoamiCode = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($WhoamiCode -ne 0) {
    Write-Host "👉 正在打开浏览器登录 Cloudflare 授权..." -ForegroundColor Yellow
    & npx wrangler login
    if ($LASTEXITCODE -ne 0) { throw "Cloudflare 登录失败" }
}

$DbName = "tmail-db"
$BucketName = "tmail-attachments"
$UuidRegex = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

# 3. 创建或获取 D1 数据库
Write-Host "`n[3/6] 创建或获取 D1 数据库 ($DbName)..." -ForegroundColor Cyan
$ErrorActionPreference = "Continue"
$CreateOut = (& npx wrangler d1 create $DbName 2>&1 | Out-String)
$ErrorActionPreference = "Stop"

$DbId = ""
if ($CreateOut -match $UuidRegex) {
    $DbId = $Matches[0]
}
if ([string]::IsNullOrWhiteSpace($DbId)) {
    $ErrorActionPreference = "Continue"
    $ListOut = (& npx wrangler d1 list --json 2>&1 | Out-String)
    $ErrorActionPreference = "Stop"
    try {
        $Dbs = $ListOut | ConvertFrom-Json
        $Matched = $Dbs | Where-Object { $_.name -eq $DbName } | Select-Object -First 1
        if ($Matched) { $DbId = $Matched.uuid }
    } catch {
        $ListText = (& npx wrangler d1 list 2>&1 | Out-String)
        foreach ($line in ($ListText -split "`r?`n")) {
            if ($line -match $DbName -and $line -match $UuidRegex) {
                $DbId = $Matches[0]
                break
            }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($DbId)) {
    Write-Host "❌ 无法自动获取 D1 database_id，请手动运行 'npx wrangler d1 list' 并填入 wrangler.toml。" -ForegroundColor Red
    exit 1
}

Write-Host "✅ D1 database_id: $DbId" -ForegroundColor Green
$WranglerContent = Get-Content $WranglerPath -Raw -Encoding UTF8
$WranglerContent = [regex]::Replace($WranglerContent, 'database_id\s*=\s*"[^"]+"', "database_id = `"$DbId`"")
Set-Content -Path $WranglerPath -Value $WranglerContent -Encoding UTF8

# 4. 创建 R2 存储桶
Write-Host "`n[4/6] 创建 R2 附件存储桶 ($BucketName)..." -ForegroundColor Cyan
$ErrorActionPreference = "Continue"
$R2Out = (& npx wrangler r2 bucket create $BucketName 2>&1 | Out-String)
$R2Code = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($R2Code -ne 0) {
    if ($R2Out -match 'already exists|10004') {
        Write-Host "ℹ️  R2 存储桶已存在，跳过创建。" -ForegroundColor Gray
    } else {
        Write-Host "⚠️  R2 存储桶创建返回提示（请确认已在 Cloudflare 控制台激活免费 R2 服务）：" -ForegroundColor Yellow
        Write-Host $R2Out
    }
} else {
    Write-Host "✅ R2 存储桶 ($BucketName) 创建成功。" -ForegroundColor Green
}

# 5. 初始化远程 D1 表结构
Write-Host "`n[5/6] 初始化远程 D1 数据库表结构..." -ForegroundColor Cyan
& npx wrangler d1 execute $DbName --remote --file=./schema.sql -y
if ($LASTEXITCODE -ne 0) { throw "D1 数据库初始化失败" }

# 6. 部署 Worker
Write-Host "`n[6/6] 部署 TMail v4 Worker 与手机/电脑自适应前端..." -ForegroundColor Cyan
& npx wrangler deploy
if ($LASTEXITCODE -ne 0) { throw "wrangler deploy 部署失败" }

Write-Host "`n==================================================" -ForegroundColor Green
Write-Host "🎉 TMail v4 部署完成！" -ForegroundColor Green
if (-not [string]::IsNullOrWhiteSpace($CleanWeb)) {
    Write-Host "👉 网站访问地址: https://$CleanWeb（DNS 与 SSL 约 1 分钟内自动生效）" -ForegroundColor Cyan
}
Write-Host "👉 打开网站后立即创建你的首个管理员账号（创建后公开注册默认自动关闭）。" -ForegroundColor Cyan
Write-Host "👉 如需启用真实对外发信，请运行：npx wrangler secret put RESEND_API_KEY" -ForegroundColor Yellow
Write-Host "==================================================" -ForegroundColor Green
