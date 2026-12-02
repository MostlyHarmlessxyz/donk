# RFR-3 冻结候选发布记录

**生产构建通过，宿主机发布阻断。** 目标配置要求 MESL 启动零拉取。冻结版在隔离回环夹具中恢复订阅缓存后，模拟端点仍收到一次 HTTP GET。现网继续运行 `donk v0.1.0-beta.7-50-g1a6055af`。

| 交付状态 | 2026-12-02 实测结果 |
| --- | --- |
| 已构建 | x86_64 Linux，两个 release 二进制均报告 `v0.1.0-beta.7-69-g1e2cb74f`。 |
| 已部署 | 否。现网二进制、配置和 include 与切换前备份逐字节一致。 |
| 已从目标环境验证 | 离线预检通过。候选运行时未上线，部署后的五项在线验收未执行。原服务仍为 `active`，启动时间和主 PID 与预检开始时一致。 |

## 版本与产物

独立构建副本的 HEAD 与远端候选分支均为 `1e2cb74ffbe8bbc371a68f4d194f4a56b935e129`。草案 PR 从 `agent/codex-implementer/rfr-3` 指向远端 `main` 的 `f621ab0b`。候选包含本地 `main` 的 `1a6055af`。[PR #7](https://github.com/MostlyHarmlessxyz/donk/pull/7)

使用 Rust 1.100.0、仓库指定的 eBPF nightly 和经过校验的两套 Doona 资源执行生产构建。新编译的 eBPF ELF 为 3,252,496 字节，含 `.BTF` 和 `.BTF.ext`，完整字节在最终 `donk` 中出现一次。

```sh
cargo build --release -p honk-core -p honk-tool --features "honk-core/ebpf,honk-core/native-ui"
```

产物目录为 `~/rfr3-release-1e2cb74f.zsM1cQ/src/target/release/`。可在该目录运行 `sha256sum -c ../../../SHA256SUMS` 复核。

| 产物 | SHA-256 |
| --- | --- |
| `donk` | `c67e5368e8021de61541e7f1481adb837dd201aaf24ee0cb52c119ad5b36d28d` |
| `donk-tool` | `fccda4254cea4f52eb17bf6bf5a7a2f178370645abdea65022d8ae793298ef89` |

## 宿主机备份与预检

已核对 `sudo -n` 的读写及服务重启权限。root 专用备份目录为 `/var/backups/honk-rfr3-20261202T114956Z-cVqaHB/`，含两个二进制、主配置、原 include、SQLite 在线 `.backup` 快照和校验清单。快照 `PRAGMA integrity_check` 返回 `ok`，含两个非空订阅缓存体。该快照取自预检时刻。

候选配置为 `/var/tmp/donk-candidate-1e2cb74f.ZdPVQt/config.dae`，属主为 root，权限为 0600。订阅段与 include 逐字节核对通过，保留 MESL 的 `interval: 0s` 和全局 `store_subscribe: true`。bootstrap 改用外部 IP，通用 DoH 竞速的两路分别经香港和新加坡池。四个区域池使用 `min_moving_avg`。七个业务组保留 selector，备用池按下表配置。

| 业务组 | final |
| --- | --- |
| Daily-iKuuu、Download-001x | iKuuu-SG-IEPL |
| AI-Google | MESL-US |
| AI-MESL、Development、Media | iKuuu-AI-IEPL |
| Messaging | iKuuu-HK-IEPL |

在隔离网络命名空间和只读宿主数据目录下，`donk validate -c` 退出 0，提示 `subscription-not-fetched`。系统调用跟踪记录 0 次 IP 网络调用。带测试流量参数的 `donk-tool route -c` 五例均退出 0，均报告原生规则可编译。

| 离线路由样例 | 出口 | 命中位置 |
| --- | --- | --- |
| IPv4 私网 | direct | 原有私网规则 |
| IPv6 链路本地、ULA | direct | 新增首条规则，含 `fe80::/10`、`fc00::/7` |
| 公网 IPv4、IPv6 | Daily-iKuuu | fallback |

## 启动复现与上线条件

夹具使用只有回环接口的网络命名空间、mock eBPF、私有 SQLite 库和合成订阅。首次启动收到 1 次 GET 并写入缓存。第二次启动使用同一数据库，日志出现 `Restored subscription`，端点又收到 1 次 GET。冻结产物和现网版本在该夹具中结果相同。两次试验均未使用真实订阅或凭据。

冻结实现先为各启用订阅排队，再恢复缓存。零间隔关闭后续定时刷新，首次拉取仍会执行。解除上线阻断的验收条件是同一夹具第二次启动成功恢复缓存节点，端点收到 **0 次 GET**。[启动调度](https://github.com/MostlyHarmlessxyz/donk/blob/1e2cb74ffbe8bbc371a68f4d194f4a56b935e129/crates/honk-core/src/subscription/supervisor.rs#L1065-L1077) · [缓存恢复与首轮拉取](https://github.com/MostlyHarmlessxyz/donk/blob/1e2cb74ffbe8bbc371a68f4d194f4a56b935e129/crates/honk-core/src/subscription/supervisor/startup.rs#L75-L101)

候选的服务状态、组降级诊断、国内外 DNS、认证 warm 探测的延迟与健康回写、双栈联网及分流均待部署后实测。此前 4,956 项测试通过是独立 QA 的结果。本轮未重跑 workspace 全套测试或 eBPF VM 门禁。
