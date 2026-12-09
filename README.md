# TMail v4 全功能云端邮箱系统（支持自定义网站域名 + Cloudflare 全栈）

## 核心特性
- **自有域名一键绑定**：运行部署脚本时直接输入你的网站域名（如 `mail.yourdomain.com`）与邮箱后缀域名（如 `yourdomain.com`），自动配置 Cloudflare Custom Domain 与 HTTPS 证书。
- **公开注册开关控制**：默认仅允许创建首个管理员账号，注册后自动关闭公开注册（隐藏注册入口并拒绝未授权注册）；管理员可在后台顶部栏随时一键切换开启/关闭注册。
- **多用户隔离 & 无限多域名**：支持多账号独立注册登录，首位注册用户自动成为管理员，可在后台无限新增域名。
- **R2 附件收发**：完整邮件附件存入 Cloudflare R2（10GB/月免费），支持图片灯箱在线预览与一键下载。
- **可选自动删除邮箱**：新建邮箱**默认永久有效（永不自动删除）**，也可按需设置为 10 分钟 / 1 小时 / 24 小时 / 7 天 / 30 天后由 Cron 自动销毁。
- **支持发邮件与回复**：接入 Resend API（免费 3,000 封/月）支持向全网发信与携带附件；未配置 Key 时自动降级为演示模式。
- **手机 + 电脑双端自适应**：桌面端 5 列 Grid 对齐；手机端抽屉侧边栏、三行卡片列表、悬浮写信按钮与底部弹窗。

## 一键部署步骤
1. 安装 **Node.js 18+**，确保你的自有域名已托管在 Cloudflare，并在 Cloudflare 控制台左侧 **R2** 页面点击激活免费 R2 服务。
2. **Windows 一键部署**：
   直接双击项目根目录的 `deploy.bat`，或在 PowerShell 中运行：
   ```powershell
   npm run deploy:win
   ```
   **Linux / macOS 一键部署**：
   ```bash
   chmod +x scripts/deploy.sh
   ./scripts/deploy.sh
   ```
3. 脚本启动后会提示你输入：
   - **网站访问域名**：如 `mail.yourdomain.com`（留空则使用默认 `*.workers.dev`）。
   - **邮箱后缀域名**：如 `yourdomain.com`（多个用英文逗号分隔，留空保留占位域名）。
4. 等待部署完成后，约 1 分钟即可通过 `https://你的网站域名` 打开 TMail，注册首个管理员账号。

## 接入真实收信（Cloudflare Email Routing）
1. 进入 Cloudflare 域名控制台 → **电子邮件 (Email) → Email Routing**，点击启用并自动添加 MX/TXT 解析。
2. 进入 **路由规则 (Routing rules)**，编辑 **Catch-all 地址**，操作选择 **发送到 Worker (Send to a Worker)**，目标选择 **`tmail`** 并保存。

## 接入真实发信（Resend）
1. 注册 [Resend](https://resend.com)，添加并验证你的发信域名（配置 SPF/DKIM 记录）。
2. 创建 API Key，在项目根目录执行：
   ```bash
   npx wrangler secret put RESEND_API_KEY
   ```
3. 粘贴 Key 回车即可启用全网发信功能。
