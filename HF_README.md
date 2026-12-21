---
title: Atlas GPU Honeypot
emoji: 🖥️
colorFrom: blue
colorTo: green
sdk: docker
app_port: 7860
pinned: false
---

# Atlas GPU Cluster — Honeypot

伪装成一台跑大模型训练的 GPU 服务器（8 × A100 80GB），暴露 JupyterLab、Ollama、OpenAI 兼容 API、TensorBoard、Prometheus、MLflow 等典型入口。

所有探测请求全量记录。

- 日志页面：`/_log?key=<HONEYPOT_KEY>`
- JSON：`/_log.json?key=<HONEYPOT_KEY>`
