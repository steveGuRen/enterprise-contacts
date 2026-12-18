# 企业通讯录前端

React + TypeScript + Vite + Ant Design 5。

## 环境要求

- Node.js >= 18
- npm

## 安装依赖

```bash
cd web
npm install
```

## 本地联调

终端 1：启动后端（默认监听 8080）。建议用临时库避免污染正式数据：

```bash
# /tmp/contact-web.toml 中设置 db_path = "/tmp/contact-web.db"、port = 8080
CONTACT_ADMIN_PASSWORD=<管理员初始密码> cargo run -- --config /tmp/contact-web.toml
```

终端 2：启动前端开发服务器（5173，代理 `/api`、`/healthz` 到 `127.0.0.1:8080`）：

```bash
cd web
npm run dev
```

浏览器打开 <http://127.0.0.1:5173>。

## 构建与预览

```bash
cd web
npm run build     # 类型检查 + 构建，产物在 web/dist/
npm run preview   # 本地预览构建产物
```
