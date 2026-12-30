# 实测数据目录（docs/measurements）

本目录仅存放来自真实 Linux 内核运行的压测与验收记录，不提交手工估算或模拟数据。

在目标 Fedora 主机上使用 root 权限执行验收脚本后，脚本会自动在本目录生成带内核版本与时间戳的 Markdown 报告：

```bash
make build
sudo ./scripts/verify_fedora.sh
```

如需运行 `tc netem` 延迟与丢包注入对照测试，请先安装 `iproute-tc`：

```bash
sudo dnf install -y iproute-tc
```
