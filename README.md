# anyproxy

Anycast 网络下的出口代理（类似 Cloudflare WARP 的共享出口 IP）。所有节点宣告同一组出口 IP，控制平面把每个出口 IP 的源端口空间切成块（port slicing），按权重租给各节点；节点只用自己租到的端口发起连接，所以回程报文 `(出口IP, 端口)` 能被精确地导回发起连接的那个节点。

- `anyproxy control`：控制平面，HTTP API，自动分配/回收/再平衡端口段，状态持久化。
- `anyproxy node`：出口节点，SOCKS5（CONNECT + UDP ASSOCIATE）与 HTTP 代理（CONNECT + 绝对形式明文 HTTP），多出口 IP 负载均衡。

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
    B-->>A: 按 /v1/routes 端口表转发
    A-->>C: 数据
```

## 构建与运行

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
| GET | `/v1/routes` | node 或 admin | 回程导流表：`ip` + 端口区间 → 节点及其 `addr` |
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
2. 回程导流不在本程序内：anycast 回包会落到任意节点，需要一层按目的端口转发的数据面（L4 负载均衡、nftables/tc/XDP + GUE/IPIP 隧道等），规则来源为 `GET /v1/routes`。`draining` 条目仍需转发，直到其消失。
3. `drain_secs` 至少应覆盖期望保留的长连接时长；`grace_secs` 覆盖失联节点上残留流量的消亡时间。
4. 控制平面是单实例；它短暂不可用不影响已有租约，超过 `node_ttl_secs` 后节点停止新建连接（失效即关闭）。

## 测试

```sh
cargo test
```

端到端测试在进程内启动控制平面与节点，以 `127.0.0.1`/`127.0.0.2`/`127.0.0.3` 作为出口 IP，校验 SOCKS5/HTTP/UDP 流量的源端口都落在发起节点的租约内、认证与目标策略、租约过期后拒绝新连接，以及内核端口模式（内核不支持时跳过）。
