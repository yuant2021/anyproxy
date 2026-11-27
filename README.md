# anyproxy

Anycast 网络下的出口代理（类似 Cloudflare WARP 的共享出口 IP）。所有节点宣告同一组出口 IP，控制平面把每个出口 IP 的源端口空间切成块（port slicing），按权重租给各节点；节点只用自己租到的端口发起连接，所以回程报文 `(出口IP, 端口)` 能被精确地导回发起连接的那个节点。

- `anyproxy control`：控制平面，HTTP API，自动分配/回收/再平衡端口段，状态持久化。
- `anyproxy node`：出口节点，SOCKS5（CONNECT + UDP ASSOCIATE）与 HTTP 代理（CONNECT + 绝对形式明文 HTTP），多出口 IP 负载均衡。
- 回程导流：节点上的 eBPF 程序（TC ingress）把落到本机、但属于其他节点端口段的回包经 GRE 转给属主节点。

```mermaid
sequenceDiagram
    participant C as 客户端
    participant A as 节点 A
    participant B as 节点 B
    participant S as 目标服务器
    Note over A,B: 203.0.113.10 的端口 10240-26111 租给 A，26112-41983 租给 B
    C->>A: SOCKS5/HTTP CONNECT
    A->>S: SYN 源 203.0.113.10:12345
    S-->>B: SYN-ACK 到 203.0.113.10:12345（anycast 落到最近的 B）
    B-->>A: eBPF 查端口表，GRE 封装转发
    A-->>C: 数据
```

## 构建与运行

Linux 上构建需要 `clang` 与内核 uapi/libbpf 头文件（Debian/Ubuntu：`clang libbpf-dev linux-libc-dev`；可用 `CLANG=` 指定编译器），`build.rs` 会编译 `bpf/steer.bpf.c` 并嵌入二进制。

```sh
cargo build --release
./target/release/anyproxy control -c examples/control.toml
./target/release/anyproxy node    -c examples/node.toml
curl -x socks5h://alice:change-me@127.0.0.1:1080 https://ifconfig.me
```

日志级别用 `RUST_LOG`（默认 `info`）。

## 端口分配

每个出口 IP 的 `port_range` 按 `block_size` 切块，块状态：

| 状态 | 含义 |
|---|---|
| `free` | 未分配 |
| `owned` | 某节点可用于新连接 |
| `draining` | 再平衡时从节点移出：原节点保留已有连接、不再新建，`drain_secs` 后释放 |
| `quarantine` | 节点失联/退出/布局变更后冻结 `grace_secs`，防止新旧节点端口重叠 |

- 份额：存活节点按 `weight` 用最大余数法分配 `总块数 × (1 - reserve_ratio)`；预留块让新节点加入时立即有端口。
- 连续性：新块优先接在节点已有区间旁边，否则取最长空闲段起点；收缩从高端开始，租约与路由条目都保持少而连续。
- 失效即关闭：节点租约 TTL 从心跳**发出**时刻起算，不晚于控制平面判定其死亡的时刻；租约过期后节点拒绝新连接，因此端口被转给其他节点前，原节点必然已停止使用。
- 同一 `node_id` 被两个存活进程使用时，后来者收到 `409`（心跳带随机 `instance`）。
- 控制平面重启：从 `state_file` 恢复分配，并给所有节点重新计时一个 TTL，不会整体回收。`port_range`/`block_size` 变化时全部块进入隔离期。

## 节点

- 负载均衡（`balance`）：`hash`（默认，客户端 IP 加权 rendezvous 哈希，同一客户端固定出口 IP，增删 IP 只迁移受影响客户端）、`round_robin`（平滑加权轮询）、`least_conn`（活跃连接/权重最小）、`random`（加权随机）。某出口 IP 端口耗尽时自动落到下一个。
- 地址族：IPv4 目标只用 IPv4 出口，IPv6 同理；域名解析结果按有可用出口的地址族依次尝试。
- 端口模式（`port_mode`）：
  - `exclusive`（默认）：用户态位图，每个连接独占一个租到的端口，跨平台。
  - `kernel`：Linux 6.3+ `IP_BIND_ADDRESS_NO_PORT` + `IP_LOCAL_PORT_RANGE`，内核在租到的区间内选端口，不同目标可复用同一端口（四元组唯一），容量大得多。内核会把每个 socket 的区间裁剪到 `net.ipv4.ip_local_port_range`，所以只有交集部分被使用：请让 `port_range` 落在该范围内，或调大该 sysctl。连接建立后仍会校验本地端口在区间内。
- 出口 socket 设置 `IP_FREEBIND`，出口 IP 无需配置在网卡上（路由到本机即可）。
- UDP：每个 ASSOCIATE 每个地址族一个出口 socket（端口同样来自租约），随 TCP 控制连接或空闲 `udp_idle_secs` 结束；不支持分片。
- 明文 HTTP：每个请求一条上游连接并强制 `Connection: close`，去掉逐跳头与 `Proxy-Authorization`。
- 安全：`[[users]]` 同时用于 SOCKS5 用户名/密码与 HTTP `Proxy-Authorization: Basic`；`deny_private = true`（默认）拒绝回环、私网、链路本地、CGNAT、ULA、组播、文档等非公网目标。

## 回程导流（eBPF）

在节点配置里加 `[steering]` 即启用（需 Linux 6.6+，root 或 `CAP_BPF`+`CAP_NET_ADMIN`，iproute2）：

```toml
addr = "10.0.1.5"              # 本节点 underlay 地址，其他节点把回包发到这里
tcp_mss = 1432                 # 可选：上联 MTU 1500 - 40 - 28，给 GRE 头留空间

[steering]
interfaces = ["eth0"]          # 收到出口 IP 回包的以太网上联
# tunnel_v4 = "apx-gre4"       # collect_md GRE 设备，不存在时自动创建
# tunnel_v6 = "apx-gre6"       # IPv6 underlay 用的 ip6gre 设备
# resync_secs = 30
```

```mermaid
flowchart LR
    P[上联 eth0 收包] --> T{TC ingress<br/>steer_ingress}
    T -->|目的不是出口 IP / 端口不在范围 / 本节点的块 / 分片| L[本机协议栈]
    T -->|块属于节点 X| K[bpf_skb_set_tunnel_key<br/>dst = X.addr]
    K --> G[apx-gre4 / apx-gre6] --> X[节点 X 的 GRE 设备解封装<br/>内层包交给本地 socket]
```

- 数据面：`bpf/steer.bpf.c`，以 TCX 挂在 `interfaces` 的 ingress。按 `(目的 IP, (端口 - start) / block_size)` 查哈希表；ICMP 差错报文（目的不可达/超时/参数问题，含 IPv6 Packet Too Big）按被引用报文的**源端口**导流，PMTU 发现照常工作。IPv4 分片与 IPv6 扩展头不导流。
- 封装：交给 collect_md 的 `gre`/`ip6gre` 设备（`external` 模式，内核做封装与路由），underlay 地址族取属主节点 `addr` 的族；接收端同一设备负责解封装，内层包原样交给本地 socket。外层不置 DF，超出 underlay MTU 时由 IP 分片；设置 `tcp_mss` 可避免。
- 控制：节点每次心跳发现分配代数变化（以及每 `resync_secs`）就拉取 `GET /v1/routes`，只增删变化的条目；`draining` 块仍转给原属主；隔离中的块不导流。拉取失败时保留旧表。导流计数（`steered`/`icmp_steered`/`errors`/`entries`/`generation`）随心跳上报，见 `GET /v1/nodes` 的 `steer` 字段。
- 失败处理：属主不可达（无 `addr`、无 IPv6 隧道）的包直接丢弃而不是交给本机，避免本机协议栈回 RST 打断属主的连接。TCX 链接随进程退出自动卸载，崩溃的节点不会带着过期表继续转发。
- 要求：`net.ipv4.conf.all.rp_filter` 不能是 1（严格模式会丢掉隧道上解封装出来的包；隧道设备自身会被设为 0）。只支持以太网上联。

## 控制平面 API

除 `/healthz` 外都需 `Authorization: Bearer <token>`；未配置对应 token 时开放（启动时告警）。

| 方法 | 路径 | Token | 说明 |
|---|---|---|---|
| POST | `/v1/nodes/{id}/heartbeat` | node | 注册/心跳，上报统计，返回租约 |
| POST | `/v1/nodes/{id}/leave` | node | 主动退出，端口立即进入隔离 |
| GET | `/v1/nodes` | admin | 节点、存活时间、各 IP 端口数、统计 |
| PUT | `/v1/nodes/{id}` | admin | `{"drain": true}` 维护排空 |
| DELETE | `/v1/nodes/{id}` | admin | 移除节点（若仍在心跳会重新加入） |
| GET | `/v1/egress` | admin | 出口 IP 及空闲/隔离/各节点端口数 |
| PUT | `/v1/egress/{ip}` | admin | 新增或修改 `{"weight": 2, "enabled": false}` |
| DELETE | `/v1/egress/{ip}` | admin | 删除出口 IP |
| GET | `/v1/routes` | node 或 admin | 回程导流表 `{generation, layout, routes}`：`ip` + 端口区间 → 节点及其 `addr` |
| GET | `/v1/state` | admin | 完整状态（与 `state_file` 相同） |

```sh
curl -H 'Authorization: Bearer change-me-admin' http://10.0.0.1:7700/v1/egress
curl -X PUT -H 'Authorization: Bearer change-me-admin' -H 'Content-Type: application/json' \
     -d '{"weight":1}' http://10.0.0.1:7700/v1/egress/203.0.113.12
curl -X PUT -H 'Authorization: Bearer change-me-admin' -H 'Content-Type: application/json' \
     -d '{"drain":true}' http://10.0.0.1:7700/v1/nodes/sjc-01
```

## 部署要点

1. 所有节点通过 BGP 宣告出口 IP 前缀，出口 IP 路由到本机（如 `ip route add local 203.0.113.0/24 dev lo`）。
2. 每个节点开启 `[steering]` 并配置可互通的 `addr`；节点之间放通 GRE（IP 协议 47）。也可以不用内置导流，改由外部 L4 负载均衡按 `GET /v1/routes` 转发。
3. `drain_secs` 至少应覆盖期望保留的长连接时长；`grace_secs` 覆盖失联节点上残留流量的消亡时间。
4. 控制平面是单实例；它短暂不可用不影响已有租约，超过 `node_ttl_secs` 后节点停止新建连接（失效即关闭）。

## 测试

```sh
cargo test
```

端到端测试在进程内启动控制平面与节点，以 `127.0.0.1`/`127.0.0.2`/`127.0.0.3` 作为出口 IP，校验 SOCKS5/HTTP/UDP 流量的源端口都落在发起节点的租约内、认证与目标策略、租约过期后拒绝新连接，以及内核端口模式（内核不支持时跳过）。

回程导流测试需要 root（网络命名空间、TC、BPF）：

```sh
scripts/test-steering.sh
```

它用 4 个网络命名空间搭出两个共享出口 IP 的节点和一台服务器，服务器到出口 IP 的路由只指向节点 B；经节点 A 发起的 TCP/UDP 流量只有在 B 把回包导流给 A 时才能完成，并核对 B 上报的导流计数。
