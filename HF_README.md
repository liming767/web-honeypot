---
title: Web Honeypot
emoji: 🍯
colorFrom: yellow
colorTo: red
sdk: docker
app_port: 7860
pinned: false
---

# Web Honeypot

伪装成一台有内容的服务器：WordPress 后台、Laravel `.env`、`.git/config`、Apache `server-status`、Spring `actuator/env`、Swagger、phpMyAdmin、Adminer、WebLogic 控制台。

所有探测请求全量记录。

日志：`/_log?key=<HONEYPOT_KEY>`
JSON：`/_log.json?key=<HONEYPOT_KEY>`
