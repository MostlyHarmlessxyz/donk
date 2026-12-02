# RFR-3 冻结候选发布记录

**目标环境验收已获 AGY Lead 放行。PR #7 已转为 Ready for Review，清理临时明文后，宿主机服务仍为 `active`。**

| 交付状态 | 2026-12-02 结果 |
| --- | --- |
| 已构建 | 复用冻结 SHA `1e2cb74ffbe8bbc371a68f4d194f4a56b935e129` 的两个生产产物，重新核对完整 SHA-256。 |
| 已部署 | 逐文件原子安装 `/usr/bin/donk`、`/usr/bin/donk-tool` 和主配置后重启服务。运行中进程的可执行文件摘要与冻结产物一致，版本为 `donk v0.1.0-beta.7-69-g1e2cb74f`。 |
| 已从目标环境验证 | 服务与 MESL 缓存、国内外 DNS、双栈连通性及分流通过。Clash 诊断和 Native API 探测的限制见下表。 |

## 宿主机在线验收

| 验收项 | 目标机证据 |
| --- | --- |
| ① 服务与 MESL | `systemctl is-active honk-core.service` 返回 `active`，自动重启计数为 0。日志记录 MESL 恢复 172 个订阅节点，`MESL-US` 区域组解析出 14 个成员，与切换前相同。启动检查产生 1 条 MESL HTTP 403 刷新告警。随后只读比较 SQLite 中 MESL 的订阅体，与切换前快照逐字节一致。手动刷新次数为 0。 |
| ② 控制面、数据面与代理组 | `sudo /usr/bin/donk-tool diagnose` 退出 1。进程、netns、veth、策略路由和五张 BPF 图共 9 项通过。唯一失败项是默认 Clash 端口 9090，切换前后均未监听。Native API 的发现接口可达。内核出站连通表中，11 组的 TCP、DNS UDP、数据 UDP 各自的 IPv4 和 IPv6 标志均为可用（66/66）。AGY Lead 据此判定组健康验收通过。 |
| ③ DNS | 向 `127.0.0.1:10535` 查询百度、腾讯、Cloudflare 的 A 记录和 `ipv6.google.com` 的 AAAA 记录。四次均返回 `NOERROR`，答案数分别为 3、3、2、5，`SERVFAIL` 为 0。 |
| ④ 主动探测与 reload | 宿主机匿名读取组清单返回 HTTP 401。AGY Lead 采纳 QA 真实二进制集成环境中对探测限流及 reload 后 `health_updated: true` 的验证结果。宿主机上的测速留给用户从已登录的 Doona 面板验收。 |
| ⑤ 双栈与分流 | 禁用显式代理后，`curl -4` 访问百度、Cloudflare 及 `curl -6` 访问 Google 的 IPv6 站点均返回 HTTP 200。按实际目的地址、TCP 端口及本地源端口关联 eBPF 流表，三条流分别走 `direct`、代理组 10、代理组 5；对应配置路由分别为 `direct`、`Daily-iKuuu`、`AI-Google`。 |

切换前核对了原版的两个二进制、主配置及 include，均与上一份备份一致。最新回滚目录为 `/var/backups/honk-rfr3-20261202T122125Z-9atmicng/`（root，0700）。新的 SQLite 在线 `.backup` 快照通过 `integrity_check`，五个备份文件均通过 SHA-256 清单复核。宿主机连通且 MESL 缓存完整，未触发回滚。

PR 转换前后，GitHub 返回的 head 均为冻结 SHA。转换后回读为 `state=OPEN`、`isDraft=false`。已删除 `/var/tmp/donk-candidate-1e2cb74f.ZdPVQt` 并确认路径已不存在。清理后复核了上述回滚目录的属主及权限（`root:root`，`0700`），`systemctl is-active honk-core.service` 返回 `active`。

## 版本与产物

独立构建副本的 HEAD 与远端候选分支均为 `1e2cb74ffbe8bbc371a68f4d194f4a56b935e129`。创建 PR 时，源分支为 `agent/codex-implementer/rfr-3`，目标分支为远端 `main@f621ab0b`。候选包含本地 `main` 的 `1a6055af`。[PR #7](https://github.com/MostlyHarmlessxyz/donk/pull/7)

使用 Rust 1.100.0、仓库指定的 eBPF nightly 和经过校验的两套 Doona 资源执行生产构建。新编译的 eBPF ELF 为 3,252,496 字节，含 `.BTF` 和 `.BTF.ext`，完整字节在最终 `donk` 中出现一次。

```sh
cargo build --release -p honk-core -p honk-tool --features "honk-core/ebpf,honk-core/native-ui"
```

产物目录为 `~/rfr3-release-1e2cb74f.zsM1cQ/src/target/release/`。可在该目录运行 `sha256sum -c ../../../SHA256SUMS` 复核。

| 产物 | SHA-256 |
| --- | --- |
| `donk` | `c67e5368e8021de61541e7f1481adb837dd201aaf24ee0cb52c119ad5b36d28d` |
| `donk-tool` | `fccda4254cea4f52eb17bf6bf5a7a2f178370645abdea65022d8ae793298ef89` |

## 首轮备份与离线预检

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

## 启动检查裁决

隔离回环夹具和本次真实启动均观察到零刷新间隔下的一次启动检查。AGY Lead 已放行这次检查。上线验收要求在预期 403 后保留缓存，并禁止手动循环刷新。独立 QA 在该 SHA 上的全特性 workspace 联跑有 4,956 项通过。本轮复用了已验产物，执行了上述宿主机在线检查。
