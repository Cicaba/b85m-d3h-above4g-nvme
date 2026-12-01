# 技嘉 GA-B85M-D3H（rev 1.0 / 1.1 / 1.2）修改版 BIOS F15

> **实验性修改：从未在真机上运行过。** 所有验证都是离线做的（代码仿真 + 多套独立解析器交叉比对）。
> 请先读完"风险"和"刷写步骤"再决定是否使用。

## 两个修改版

| 文件 | 内容 | SHA256 开头 |
|---|---|---|
| `mod-experimental-nvme/B85MD3H.F15` | **4G 修改 + NVMe 驱动**（在下一行那个镜像的基础上多一个模块） | `81e47b90…` |
| `mod-experimental/B85MD3H.F15` | 只有 4G 修改（给 Tesla V100 用） | `928ad429…` |
| `stock-F15-original/B85MD3H.F15` | 技嘉官方 F15 原版，用于回滚 | `ef3730ca…` |

- `SHA256SUMS.txt`：三个文件的完整 SHA256，刷之前先核对。
- `verification\`：全部校验报告；`nvme-donor\` 里是 NVMe 驱动的来源信息和驱动本体。
- `..\scripts\`：生成和校验用的全部脚本。

适用范围：GA-B85M-D3H **rev 1.0 / 1.1 / 1.2**（三者共用同一套 BIOS，基于官方 F15）。**rev 2.0 / 2.1 是另一块板，不能用。**

## 改了什么：4G 修改（两个版本都有）

基于官方 F15 共 12 处修改，涉及 5 个模块：

| 模块 | 改动 | 来源 |
|---|---|---|
| `PciBus` | 设备的 64 位 BAR 合计 ≥16GB 时不再清零 BAR（上限提到 64TB） | 上游 ReBarUEFI |
| `PciHostBridge` | 接受长度 ≥4GB 的地址窗口 | 定制 |
| `PciHostBridge` | 长度 ≥4GB 的"可预取 64 位"窗口分配到 64GB–512GB 区域（上限 512GB−1） | 定制 |
| `PciHostBridge` | 启动时向 DXE 核心登记 64GB–512GB 的 MMIO 区域 | 定制 |
| `PciHostBridge` | 窗口分配在 4G 以上后，设置内存属性并通知 CPU 驱动 | 定制 |
| `PciHostBridge` | `PciRootBridgeIo.Mem.Read / Write` 去掉 4G 限制（2 处） | 上游 ReBarUEFI |
| `Runtime` | `CpuIo.Mem` 读写去掉 4G 限制（2 处） | 上游 ReBarUEFI |
| `NBPEI` | CPU 物理地址位宽 36 → 39 位（1 个字节，原位修改） | 上游 ReBarUEFI |
| `AmiBoardInfo` | DSDT 里加入 4G 以上的 PCI 地址窗口声明（Windows 需要） | 上游 ReBarUEFI 的 Haswell 配方 |

设计原则：**只有"长度 ≥4GB 的可预取 64 位窗口"才搬到 4G 以上**，其余所有地址分配逻辑与原厂相同。
因此不插大 BAR 显卡时，运行时行为与原厂一致（离线仿真验证了这一点）。

没动的部分：描述符区、ME 区、BIOS 设置变量区、PEI 卷（除 NBPEI 那 2 个字节）、CPU 微码文件、卷顶复位向量——与原厂逐字节相同。

## 加了什么：NVMe 驱动（只在 `mod-experimental-nvme` 里）

- **原厂 F15 完全没有 NVMe 驱动**：把它解包后的全部 2581 个模块扫了一遍，没有任何 NVMe 相关内容。
- **驱动来源**：技嘉官方 **GA-Z97X-UD5H F10** BIOS 里的 `Nvme` 模块（2015-08 构建）。选它的原因：
  - 和 F15 是同一代固件核心（DXE 核心、PciBus 等模块大小几乎一致），调用约定相同；
  - 不依赖 PCD 协议。先试过的 B150M-D3H F6 和 X99-UD4 的驱动都依赖 PCD 协议，而 F15 没有这套基础设施，放进去等于没加。
- **放在哪**：FVMAIN_COMPACT 里那个压缩的 DXE 卷的末尾。原卷只剩 3.6KB 空闲，放不下，所以把卷从 0x752000 撑大到 0x757000（卷头长度、块表和校验和同步更新）。这和 UEFITool 往满卷里插文件的做法相同。
- **驱动的行为**：标准 UEFI 驱动，没有依赖节，入口只登记自己；只有 PCI 类别为"海量存储 / NVMe 控制器"的设备才会被它接管。**不插 NVMe 时它不做任何事。**
- **只支持 UEFI 模式从 NVMe 启动。** Legacy（CSM）模式启动 NVMe 需要配套的 `NVMEINT13` 模块，没有加——它要调用 CSM 模块的内部接口，而 F15 的 CSM 模块和 Z97 的差异很大，不兼容会卡死。
- 也没加 `NvmeSmm`（SMM 模块，负责睡眠/休眠时的电源管理）和驱动的 BIOS 设置页面资源（F15 没有这种机制）。

## 验证了什么

| 项目 | 结果 |
|---|---|
| 4G 修改的代码路径在 CPU 仿真器里实际执行（Unicorn，原版对照 + 修改版） | 35 项全部通过 |
| 从 NVMe 版镜像里读回修改过的模块，重跑上面的仿真 | 35 项全部通过 |
| 4G 修改版：UEFIExtract（独立工具）完整解析 | 成功，结构与原厂只差预期的 6 处 |
| 4G 修改版：独立脚本逐文件比对 192 个固件文件 | 28 项全部通过 |
| NVMe 版：独立脚本比对"4G 修改版 vs NVMe 版" | 41 项全部通过：原有 192 个文件逐字节不变，只多一个 `Nvme`，卷外区域完全相同 |
| NVMe 版：UEFIExtract 完整解析，报告逐行比对 | 成功，只有 40 行预期差异，解析信息与上一版完全一致 |
| 所有固件文件的头部校验和、数据校验和，卷头校验和 | 全部有效 |
| 从 NVMe 版镜像里用 UEFIExtract 重新解出驱动，与来源驱动比对 | 逐字节一致 |
| DSDT 重编译与原厂的语义比对 | 只差预期的 3 处 |

4G 修改调用的 DXE 服务函数偏移，这次对照 DXE 核心里的真实服务表和原厂代码重新核实过：设置内存属性的调用确实会经 `EFI_CPU_ARCH_PROTOCOL` 通知 CPU 驱动。

验证过程中拦下了多个会导致不开机的错误（栈指针失衡、常量拼错、工具破坏填充文件、我自己的脚本擦掉了微码文件等）。这正是它们现在都在校验里的原因。

## 没验证什么（重要）

真机上的表现全部未验证，包括：

- **能否启动**（两个版本都没有在硬件上跑过）。
- **NVMe**：驱动在这块板上能否被加载、能否认到盘、能否引导系统；卷撑大后 PEI 阶段的解压是否正常；睡眠/休眠时的表现（没带 `NvmeSmm`）。
- **4G 修改**：4G 以上窗口在真实 DXE 核心里的完整分配流程（只做了静态分析和局部仿真）；CpuDxe 是否会为尚未映射的 4G 以上区间建页表（调用路径已静态确认到它，但它的行为没法离线验证）。
- 核显的显存窗口会和 V100 一起被放到 4G 以上，Intel 的固件/系统驱动在这种布局下是否正常。
- 亮机卡插在第二槽时的显存窗口也会被搬到 4G 以上（经过芯片组的 PCIe 根端口），这一段没有验证。
- Windows / Linux 驱动对这块板子上 V100 的支持。

## 刷写前要知道的事

**关于 V100**

1. **V100 没有视频输出接口。** 需要带核显的 CPU 接主板的视频口，或者另一张能输出画面的卡。
2. **插槽布局**（查了官方手册）：从上到下依次是 PCIEX16（CPU 直出，PCIe 3.0 x16）、PCI1、PCI2、PCIEX4（芯片组，只有 x4、PCIe 2.0）。V100 是双槽厚卡，插 PCIEX16 只会挡住 PCI1。
3. **V100 插 PCIEX16。**
4. **供电**：V100 PCIe 250W 的卡上供电口是 **CPU/EPS 型 8pin**（键位和普通显卡 8pin 不同），需要电源有多余的 EPS 8pin 线，或专用的转接线；电源建议 550W 以上。动供电前请对照卡的实物确认。
5. **驱动**：V100 要装 NVIDIA 的数据中心/Tesla 驱动，不是普通 GeForce 驱动。Linux 用标准 NVIDIA 驱动即可。
6. **BIOS 设置**：`CSM` 开或关都行；本修改不依赖 ReBAR 相关设置。"Memory Remap"保持默认，不要动。

**关于 NVMe**

7. **插槽**：NVMe 转接卡插 PCIEX4（最下面那个 x16 形状的槽），走芯片组的 PCIe 2.0 x4。第二槽给了 NVMe，就没有位置插亮机卡了，显示要靠核显（或插在 PCI 槽里的老显卡）。
8. **启动模式**：系统要用 **UEFI 模式**安装（GPT 分区表）。如果启动项里看不到 NVMe，把 `CSM Support` 设为 Disabled（或启动模式选 UEFI Only）。
9. **系统**：Windows 8.1 / 10 / 11 和 Linux 自带 NVMe 驱动；Windows 7 需要额外打补丁。
10. **睡眠/休眠**：没带 `NvmeSmm`，如果出现睡眠后找不到盘或休眠恢复失败，先关掉睡眠/休眠。

**关于双显卡**（如果亮机卡插第二槽）

11. 插上 V100 后，亮机卡的显存窗口也会跟着搬到 4G 以上，这条路没验证过，可能黑屏；黑屏就拔掉 V100。装上亮机卡后、插 V100 之前，先把 `Peripherals → Initial Display Output` 设成 `PCIe 2 Slot`（第二槽在 BIOS 里叫这个名字）。

## 刷写步骤（分四步，每步确认后再进行下一步）

**准备**
- 一个 FAT32 格式的 U 盘，放入要刷的 `B85MD3H.F15`，核对 SHA256。
- 最好备一个 SPI 编程器（CH341A 之类）。这块板规格页写的是双 BIOS 芯片、支持 DualBIOS，主 BIOS 启动失败时备份 BIOS 会自动恢复，但不要把它当成一定成功的保障。
- 记下当前的 BIOS 设置（刷写后可能需要重新设置）。

**第 1 步：刷 `mod-experimental`，不插 V100 和 NVMe**
确认能正常进系统和 BIOS，USB3、音频、睡眠等日常功能正常。这一步只验证 4G 修改本身。

**第 2 步：刷 `mod-experimental-nvme`，仍不插 V100 和 NVMe**
再确认一遍能正常启动。这一步验证 NVMe 驱动能被加载、卷撑大后没有问题（不插盘时驱动不做任何事）。

**第 3 步：断电插上 NVMe**
能进系统后，确认认到了盘：
- Windows：设备管理器里能看到 NVMe 盘。
- Linux：`lspci -vv` 能看到 `Non-Volatile memory controller`，`lsblk` 里有 `nvme0n1`。
如果要把系统装到 NVMe 上，此时用 UEFI 模式安装。

**第 4 步：断电插上 V100、接好供电**
1. 如果点不亮或卡住：拔掉 V100 再开机。按设计，此时系统应恢复到第 3 步的状态。
   这说明 4G 以上路径在你的硬件上有问题，请把现象反馈回来（卡在哪一步、有无报错码、蜂鸣）。
2. 能进系统后，确认地址分配成功：
   - Windows：设备管理器 → 查看 → 依类型排序的资源 → 应出现"大内存"一项；V100 的设备属性 → 资源里 BAR 的地址应远大于 4GB（如 0x7xxxxxxxxx）。
   - Linux：`sudo dmesg | grep -i "root bus resource"`，最后一行的范围应超过 `0xffffffff`；`lspci -vv` 看 V100 的 "Region 1" 地址。

想少刷一次可以跳过第 1 步。但那样如果第 2 步就点不亮，分不清是 4G 修改还是 NVMe 驱动的问题。

## 回滚

- 能进 BIOS：用 Q-Flash 刷回 `stock-F15-original/B85MD3H.F15`。
- 点不亮：先拔掉 V100 和 NVMe 试；仍不行则等 DualBIOS 自动恢复，或用编程器把原厂文件写回主 BIOS 芯片。
- 用编程器写回时请写**完整 8MB 镜像**。

## 风险

- **刷写本身有风险。** 这块板没有免 CPU 的刷写功能，最坏情况需要编程器。
- 两个修改版都未经真机验证，可能存在没发现的固件问题。
- NVMe 驱动是别的主板 BIOS 里的现成模块，在这块板上是否正常工作没有验证过。
- 本修改只针对 rev 1.0/1.1/1.2 的 F15。刷错版本可能变砖。
- 4G 以上地址在固件阶段的行为（核显输出、V100 的 UEFI 驱动）有不确定性，见"没验证什么"。

## 参考

- ReBarUEFI（补丁思路与 Haswell 的 DSDT 配方）：https://github.com/xCuri0/ReBarUEFI
  - 使用 UEFIPatch 的说明：https://github.com/xCuri0/ReBarUEFI/wiki/Using-UEFIPatch
  - DSDT 修改：https://github.com/xCuri0/ReBarUEFI/wiki/DSDT-Patching
  - 含同款主板 rev 1.2 记录的 issue：https://github.com/xCuri0/ReBarUEFI/issues/14
- 技嘉官方支持页：https://www.gigabyte.com/Motherboard/GA-B85M-D3H-rev-10-11/support
- 技嘉规格页（双 BIOS、DualBIOS）：https://www.gigabyte.com/Motherboard/GA-B85M-D3H-rev-10-11/sp
- 技嘉官方手册（插槽布局、BIOS 设置项）：https://download1.gigabyte.com/Files/Manual/mb_manual_ga-b85m-d3h_e.pdf
- NVMe 驱动来源：https://download1.gigabyte.com/FileList/BIOS/mb_bios_ga-z97x-ud5h_f10.zip
- 给老 AMI UEFI BIOS 加 NVMe 驱动的社区做法：https://www.winraid.level1techs.com/t/howto-get-full-nvme-support-for-all-systems-with-an-ami-uefi-bios/30826
