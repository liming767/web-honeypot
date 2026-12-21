# Web Honeypot 🍯

一个一键部署的 Web 蜜罐，伪装成一台**有真实内容的服务器**，记录全网扫描器的探测、撞库与漏洞利用尝试。

## 伪装了哪些入口

| 路径 | 伪装成 |
|---|---|
| `/wp-login.php` | WordPress 登录页（撞库目标） |
| `/.env` | Laravel 生产配置，含假数据库密码与假 AWS Key |
| `/.git/config` | 泄露的 Git 仓库配置，指向内部 GitLab |
| `/server-status` | Apache 服务器状态页（运行 218 天、184 万次访问） |
| `/actuator/env` | Spring Boot 环境变量，含假 MySQL / Redis / JWT 密钥 |
| `/swagger-ui.html` `/v2/api-docs` | 内部管理 API 文档 |
| `/phpmyadmin/` | phpMyAdmin 5.2.1 登录 |
| `/adminer.php` | Adminer 4.8.1 |
| `/console/login/LoginForm.jsp` | WebLogic 12.2.1.4 控制台 |

所有访问全量记录：时间、IP、方法、路径、UA、POST body、请求头。

## 部署方式一：Hugging Face Spaces（免费 2 vCPU / 16 GB，只需邮箱）

1. 注册 https://huggingface.co
2. New → Space → SDK 选 **Docker** → 名称随意 → 可见性选 **Public**
3. 进入 Space 的 **Files** 页，上传本仓库的 `app.py`、`requirements.txt`、`Dockerfile`
4. 把 `HF_README.md` 的内容保存为 `README.md`（覆盖原文件）
5. 在 Space 的 **Settings → Variables** 里加 `HONEYPOT_KEY`，值设成你自己的密码
6. 等 2–3 分钟构建完，得到 `https://用户名-空间名.hf.space`

## 部署方式二：Render（免费 512 MB，不需信用卡）

1. Fork 本仓库到你的 GitHub
2. 打开 https://render.com/deploy
3. 选 fork 后的仓库 → Deploy
4. 在环境变量里把 `HONEYPOT_KEY` 改成自己的密码

## 查看日志

```
https://你的地址/_log?key=你设的密码
```

页面 30 秒自动刷新，包含总请求数、独立 IP、热门路径、最活跃 IP 排行和明细表。

## 注意

- 只记录，不反制、不主动探测对方
- 免费容器文件系统是临时的，重启后日志清空；重要数据请定时导出 `/_log.json`
- 不要在蜜罐上登录任何真实账号
