# GPU Node Honeypot

伪装成一台直接暴露在公网的 GPU 训练机，页面故意做得很朴素：

- 首页：Apache 风格 `Index of /` 目录列表（runs/、checkpoints/、models/、train.py、.env）
- `/lab` `/tree` `/login` — Jupyter 登录页，无样式
- `/api/kernels` `/api/terminals` — Jupyter 内核列表
- `/api/tags` `/api/ps` — Ollama 模型列表（72B / 70B）
- `/v1/models` `/v1/chat/completions` — OpenAI 兼容 API
- `/tensorboard/` — TensorBoard
- `/metrics` — Prometheus 指标（GPU 利用率、显存）
- `/nvidia-smi` — 显卡信息纯文本
- `/.env` `/.git/config` `/.git/HEAD` — 泄露配置（假 token）
- `/train.py` `/requirements.txt` — 训练脚本与依赖
- `/wp-login.php` `/phpmyadmin/` `/adminer.php` — 常规 Web 入口

所有请求全量记录：IP、方法、路径、UA、Body、Header。

## 部署 A：Hugging Face Spaces（2 vCPU / 16 GB，只需邮箱）

1. 注册 https://huggingface.co
2. New → Space → SDK 选 **Docker** → Public
3. Files 页上传 `app.py`、`requirements.txt`、`Dockerfile`，`HF_README.md` 内容存为 `README.md`
4. Settings → Variables 加 `HONEYPOT_KEY`
5. 等 2–3 分钟 → `https://用户名-空间名.hf.space`

## 部署 B：Render（512 MB，不需信用卡）

1. Fork 本仓库 → https://render.com/deploy → 选仓库 → Deploy
2. 环境变量改 `HONEYPOT_KEY`

## 看日志

```
https://你的地址/_log?key=你设的密码
```

## 注意

- 只记录，不反制
- 免费容器文件系统临时，重启日志清空，重要数据定时导出
- 不要在蜜罐上登录任何真实账号
