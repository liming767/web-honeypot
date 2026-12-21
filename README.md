# Atlas GPU Honeypot 🖥️

伪装成一台**跑大模型训练的 GPU 服务器**，吸引专门扫描 AI 基础设施的僵尸网络与投毒扫描器。

## 伪装了什么

首页展示 8 × A100 80GB、96% 利用率、三个正在跑的微调任务（Qwen2.5-72B、Llama-3.1-70B、Mixtral）。

| 入口 | 伪装成 |
|---|---|
| `/` | Atlas GPU 训练控制台，含在跑任务、显存占用 |
| `/lab` `/tree` `/login` | JupyterLab 4.1.6 登录页 |
| `/api/kernels` `/api/terminals` | Jupyter 内核与终端列表（有内核 = 可执行代码） |
| `/api/tags` `/api/ps` | Ollama 模型列表（72B、70B） |
| `/v1/models` `/v1/chat/completions` | OpenAI 兼容 API |
| `/tensorboard/` | TensorBoard 训练曲线入口 |
| `/metrics` | Prometheus 指标，含 GPU 利用率、显存、温度 |
| `/nvidia-smi` | nvidia-smi 输出 |
| `/.env` | 含假 HF_TOKEN、WANDB_API_KEY、AWS Key |
| `/.git/config` | 泄露的训练流水线仓库 |
| `/api/2.0/mlflow/experiments/list` | MLflow 实验列表 |
| `/wp-login.php` `/phpmyadmin/` `/adminer.php` | 常规 Web 入口 |

## 会引来什么攻击

- 尝试 `POST /api/kernels` 在 Jupyter 里执行命令（挖矿）
- 尝试 `POST /v1/chat/completions` 白嫖推理
- 尝试 `/api/generate` 拉模型
- 抓 `HF_TOKEN` / `WANDB_API_KEY` 后回连
- 常规 Web 漏洞扫描

## 部署

### 方式一：Hugging Face Spaces（2 vCPU / 16 GB，只需邮箱）

1. 注册 https://huggingface.co
2. New → Space → SDK 选 **Docker** → Public
3. Files 页上传 `app.py`、`requirements.txt`、`Dockerfile`，把 `HF_README.md` 内容存为 `README.md`
4. Settings → Variables 加 `HONEYPOT_KEY`
5. 等 2–3 分钟，得到 `https://用户名-空间名.hf.space`

### 方式二：Render（512 MB，不需信用卡）

1. Fork 本仓库 → https://render.com/deploy → 选仓库 → Deploy
2. 环境变量里改 `HONEYPOT_KEY`

## 看日志

```
https://你的地址/_log?key=你设的密码
```

## 注意

- 只记录，不反制
- 免费容器文件系统临时，重启日志清空，重要数据定时导出
- 不要在蜜罐上登录任何真实账号
