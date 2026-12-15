# GPU Usage Monitor

在 Linux 服务器上记录 NVIDIA GPU 占用、计算进程和主机健康指标，提供本机网页、JSON 和 CSV 导出。采集器使用 Python 标准库，数据保存在本地 SQLite。

## 快速启动

在能运行 `nvidia-smi` 和 `ps` 的 Linux 主机上使用 Python 3.10 或更高版本。在项目目录运行以下命令。

```sh
umask 077
python3 monitor.py --data-dir "$HOME/.local/state/gpu-usage-monitor"
```

默认每 30 秒采样，保留 7 天。服务只监听回环接口。按 Ctrl+C 停止，重启后需自行启动。首次采样时部分速率指标还没有基线。

在自己的电脑上将下方 SSH_HOST 替换为你配置的 SSH 别名，保持终端运行。

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:127.0.0.1:8765 SSH_HOST
```

浏览器打开 <http://localhost:8765/>。选择统计时间范围后可下载 CSV。使用 `/api/summary?hours=1` 查看近一小时的 JSON。检查 `latest.error`、`latest.process_ok`、`health.fresh` 和当前 GPU 数量，确认采集有效。

## 指标与隐私

- 同一用户在同一卡上的多个进程按一份占用时间计算。多人共享时每人单独累计。采样之间的短任务可能漏记，整卡利用率无法直接归因给某个用户。
- 主机指标包括磁盘、内存、压力和阻塞进程。部分指标依赖内核支持与读取权限。告警用于排查，程序不会停止训练进程。
- HTTP 接口没有登录验证。同机其他用户也可能访问。仅在获准监控的环境使用，避免公开端口。
- 数据库、日志、运行信息、接口响应和截图可能包含主机名、路径、用户、进程和设备标识。请将数据目录放在仓库之外，分享前检查所有导出文件。

## 测试

在 Linux 上运行 `python3 -m unittest discover -v`。安装 Node.js 后会同时运行六组模拟看板渲染测试。测试数据由 Python 动态生成，无需真实服务器快照。
