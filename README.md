# 技嘉 GA-B85M-D3H（rev 1.0 / 1.1 / 1.2）修改版 BIOS F15

技嘉 GA-B85M-D3H 的 BIOS 修改：开启 Above 4G 解码（给 Tesla V100 这类大 BAR 显卡用），并注入 NVMe 驱动。

> **实验性修改：从未在真机上运行过。** 所有验证都是离线做的。
> 改动内容、风险、刷写步骤和未验证项见 [output/README.md](output/README.md)。

## 目录

| 路径 | 内容 |
|---|---|
| `output/mod-experimental-nvme/` | 4G 修改 + NVMe 驱动 |
| `output/mod-experimental/` | 只有 4G 修改 |
| `output/stock-F15-original/` | 官方 F15 原版，回滚用 |
| `output/SHA256SUMS.txt` | 三个镜像的 SHA256 |
| `output/verification/` | 校验报告；`nvme-donor/` 是 NVMe 驱动的来源信息 |
| `scripts/` | 生成和校验用的全部脚本 |

## 没有放进仓库的

- `downloads/`：技嘉官方 BIOS 压缩包（本板的 F15，以及用作 NVMe 驱动来源的 GA-Z97X-UD5H F10 等）。
- `tools/`：UEFITool、iasl、AmiBoardInfoTool、ReBarUEFI 补丁文件等第三方工具。
- `x/`：官方 F15 压缩包的解压结果。

获取地址见 [output/README.md](output/README.md) 的"参考"和 [output/verification/nvme-donor/README.txt](output/verification/nvme-donor/README.txt)。

## 版权与许可

- `scripts/` 下的脚本是本项目自己编写的。
- 仓库里的 BIOS 镜像和 `Nvme.efi` 包含技嘉、AMI、Intel 等厂商的专有固件，版权归各自所有者，本项目不授予这些部分的任何许可。它们来自技嘉官网公开发布的 BIOS 文件，仅用于个人研究和备份。
- 修改版 BIOS 未经技嘉认可；刷写风险自负，可能导致主板无法启动。
