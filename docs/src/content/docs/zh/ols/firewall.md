---
title: 防火墙守护进程
description: 内核级封禁 —— 暴力破解升级到 nftables（litehttpd-firewalld 守护进程）
---

当暴力破解保护触发时，LiteHTTPD 可将封禁从应用层 403 升级为**内核级丢包**，
由一个小型伴随守护进程完成（`litehttpd-firewalld`，单个静态 Rust 二进制，
约 450 KB，无运行时依赖）。

## 链路原理

```
客户端超过 BruteForceAllowedAttempts
  → 模块经 unix socket 发送 "b,<ip>,<ttl>"   （每个攻击者每个窗口只发一次）
    → litehttpd-firewalld 将 IP 加入带内核超时的 nftables set
      → 该 IP 的数据包在 INPUT 与 FORWARD 钩子被丢弃
        → TTL 到期 → 内核移除规则，守护进程清理簿记
```

没有守护进程时应用层 403 照常工作——守护进程是纯增益加固（攻击者连
连接槽位都占不到）。

## 安装

```bash
# 构建（或下载 release 二进制）
cd firewalld && cargo build --release
install -m 755 target/release/litehttpd-firewalld /usr/local/bin/

# systemd
install -m 644 firewalld/litehttpd-firewalld.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now litehttpd-firewalld
```

守护进程需要 root（nftables/iptables）。其独立运行目录
`/run/litehttpd-firewalld`（`0750 root:<worker_group>`，与 BotChallenge
的 `/run/litehttpd` 隔离）下创建 socket `/run/litehttpd-firewalld/firewall.sock`
（权限 `0660`，并在 Linux 上通过 `SO_PEERCRED` 校验连接对端身份），
仅授权 OLS worker 连接；可用 `LITEHTTPD_FW_SOCK_GID` 或
`LITEHTTPD_FW_ALLOWED_UID` 覆盖。

## 内核布局

```
table inet litehttpd {
  set blocked4 { type ipv4_addr; flags timeout; }
  set blocked6 { type ipv6_addr; flags timeout; }
  chain input    { type filter hook input    priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
  chain blockfwd { type filter hook forward  priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
}
```

两条钩子链是因为 DNAT 流量（容器端口映射、NAT 网关）走 FORWARD 而非
INPUT——与 fail2ban 相同的双链做法。逐块 TTL 是内核 element 超时
（上限 30 天），即使守护进程死亡规则也会自动过期。无 `nftables` 时
自动回退到 `iptables` + `ip6tables`（`INPUT` + `FORWARD` 去重）。
回环、链路本地、多播、未指定、广播地址及运维配置的保护 IP 一律拒绝封禁。

## 持久化

封禁以原子写（`0600` 权限、10 秒防抖清理）持久化到
`/var/lib/litehttpd/firewall.db`，守护进程重启时按剩余 TTL 重新下发，
已过期条目自动丢弃。

## 已验证行为

容器 CI（真实 OLS + nftables + WordPress `wp-login.php`）：

```
第 1-3 次: 200        （阈值内）
第 4 次:   403        （越限，升级通知恰好发送一次）
第 5 次:   连接被内核丢弃
nft:       elements = { <ip> timeout 20s expires ... }
TTL 后:    流量恢复（内核超时 + 守护进程清理）
```

## 运维管理 CLI 与权限分级（v2.8.0+）

管理员（`root` 或与守护进程相同的 `euid`）可直接通过受保护的 UDS 运维单 IP 封禁：

```bash
# 查询活跃封禁（表格或 JSON）
litehttpd-firewalld status
litehttpd-firewalld status --json

# 封禁单个 IPv4/IPv6（TTL 单位秒，省略为永久封禁）
litehttpd-firewalld ban 203.0.113.50 3600 --source manual

# 解封单个 IP（仅管理员）
litehttpd-firewalld unban 203.0.113.50

# 按来源清空或全部清空（仅管理员；--all 必须显式加 --yes）
litehttpd-firewalld flush --source rate-limit
litehttpd-firewalld flush --all --yes
```

- **`SO_PEERCRED` 权限分级**：OLS worker（`allowed_uid`/`allowed_gid`）仅允许调用
  `b`/`s`/`sj`/`sa`/`q`；解封 `u` 与清空 `f` 强制要求 `cred.uid == 0 || cred.uid == daemon_euid`，
  防止被攻陷的 `nobody` worker 清空防火墙规则。
- **诚实 `flush` 与 5 秒子进程超时**：所有 `nft`/`iptables` 调用均受 5 秒有界超时保护；
  `flush` 逐项执行 `unblock()`，仅移除内核确认解除的条目，失败条目保留并置 `dirty=true`
  等待周期重试，返回 `ok f removed=N failed=M`（`failed > 0` 时 CLI 返回非零退出码）。

## 环境变量

| 变量 | 默认值 | 用途 |
|------|--------|------|
| `LITEHTTPD_FW_SOCK` | `/run/litehttpd-firewalld/firewall.sock` | socket 路径（两侧一致） |
| `LITEHTTPD_FW_DB` | `/var/lib/litehttpd/firewall.db` | 持久化文件（`0600`） |
| `LITEHTTPD_FW_SOCK_GROUP` | `nogroup,nobody` | 授予 socket 访问的组 |
| `LITEHTTPD_FW_SOCK_GID` | （按组名查找） | 数字组覆盖 |
| `LITEHTTPD_FW_ALLOWED_UID` | （未设置） | 允许通过 `SO_PEERCRED` 的额外 UID |
| `LITEHTTPD_FW_PROTECTED_IPS` | （未设置） | 逗号/空格分隔的保护 IP 列表（拒绝封禁） |
