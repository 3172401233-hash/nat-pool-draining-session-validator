# NAT Pool Draining Session Validator

面向 NAT 网关滚动升级、地址池缩小和主备切换同时发生的场景，提供一个**纯 Python 标准库、确定性、离线运行**的会话安全协议参考实现与验收器。

它不抓取、不发送真实报文，也不修改系统 NAT 表；而是在进程内建模双网关副本、延迟同步、地址池代际、端口回收、迁移围栏、非对称回程和故障注入。验收器会让“旧的 last-writer 行为”和“本项目的安全协议”跑同一份故障剧本，并用固定门禁量化题面中的 SLA。

## 一分钟运行

```bash
# 编译、14 个单元/集成测试、完整 4 种子验收并写 artifacts/ 报告
./run_checks.sh

# 快速单种子验收
python3 validate.py --quick

# 不写报告的快速自检
python3 -m nat_pool_validator --quick --no-write-report

# 只运行测试
python3 -m unittest discover -s tests -v
```

完整报告写入：

- `artifacts/nat-pool-draining-report.json`
- `artifacts/result.json`

当前环境实测（Python 3.14，仅标准库）：`run_checks.sh` 中 14 个测试全部通过；4 个确定性种子、每种子 240 条长连接和 300 条新连接的完整战役全部 `passed=true`。

## 题面故障链与对应不变量

| 题面风险 | 本实现的强制规则 |
| --- | --- |
| 一个网关按激进 TTL 判定长连接死亡并释放端口 | 本地 TTL/liveness 只是观测；释放必须经过 `LivenessArbiter`，近期双向活动、保守网关观测和回程宽限可否决释放 |
| 地址同步延迟导致两个网关视图不一致 | `SyncFabric` 为每个网关维护带延迟的事件堆和全局积压硬上限；迁移/缩池事件带序列号、载荷快照和 ACK 屏障 |
| 刚释放的外部端口被新连接拿到相同五元组 | `EndpointKey=(protocol,external_ip,external_port)` 上的绑定唯一；活动绑定、`release_pending` 和 quarantine/tombstone 记录都占用端点，分配器绝不复用 |
| 旧池地址缩小后仍被新会话使用 | 缩池代际立即把移除地址置为 `draining`；新分配只选择 `active` 地址。旧地址上的既有会话继续被固定上下文保护，但新分配和强制复用都会被拒绝 |
| 旧网关仍收到旧会话返回包 | 回程先按精确反向五元组和绑定代际匹配；旧代际包路由到旧会话/回收墓碑；本地表过期时可从权威会话恢复；不把包交给当前新绑定 |
| 非对称回程让正确会话看似过期 | 回程活动刷新权威 `last_return_at`；包可从非 owner/fenced 网关进入，路由到原客户端并计入 `asymmetric_return_recovered` |
| 错投后 TCP 序列号窗口导致 RST | 安全路径不基于“端点已复用”做 last-writer 转发；错误代际包不会进入新连接，验收断言 `misdeliveries=0`、`resets=0` |
| 同步积压、待回收和表项内存无限增长 | `NatConfig` 固定 `max_sync_backlog`、`max_pending_reclaims`、`max_sessions`、`max_bindings`、`max_table_entries`、`max_table_bytes`；超限直接拒绝并计数 |
| 轮换 30 秒内收敛 | 以 rollout 开始为起点，等待全部迁移 ACK 和缩池代际 ACK；剧本注入 4 秒特殊同步延迟，实测收敛耗时 4000 ms |
| 长连接保持率 ≥ 99.5% | 每种子 238 条非主动关闭的长连接作为分母；安全战役保持率均为 `1.0`，包级准确率均为 `1.0` |
| 正常建连 P99 增加 ≤ 10% | 配对测量朴素映射与安全建连的进程内校验耗时，并叠加固定 10 ms 建连/控制面基础时延；完整基准 P99 比值 `1.005187`（增加 `0.5187%`），原始安全校验 P99 为 `52.729 µs` |

## 核心协议

### 1. 唯一外部转发上下文

每条 NAT 映射同时使用两类键：

- 端点身份：`EndpointKey(protocol, external_ip, external_port)`，回答“这个外部地址端口当前归谁”。
- 精确流键：`Tuple5(protocol, external_ip, external_port, server_ip, server_port)` 及其反向包，回答“到达包是否属于这条会话”。

`StateStore` 中一个 `EndpointKey` 最多对应一个 `Binding`。绑定带有：

- 全局唯一 `binding_id`
- 端点复用代际 `generation`
- 归属代际 `owner_epoch`
- 随机 fencing token
- 当前 owner 网关
- 池代际 `pool_generation`
- 期望正向/反向五元组

即使同一端点在旧会话完全回收后被新会话使用，`generation` 也单调递增；路由层会检查精确反向流和旧回收记录。

### 2. 池缩小与两阶段回收

池代际变化不是简单删除地址：

```text
generation 1: 203.0.113.10/.11/.12/.13 active
generation 2: 只保留 .12/.13 active；.10/.11 立即 draining
```

- `active`：可用于新连接分配。
- `draining`：不接受新分配，但继续承载已有会话和晚到回程。
- `retired`：该地址已无 binding/reclaim 上下文后才可进入。

端口释放也经过保护期：

```text
ACTIVE
  -> RELEASE_PENDING（FIN/RST 或仲裁授权；旧上下文仍可收包）
  -> guard 到期：移除当前 Binding，保留 ReclaimRecord/tombstone
  -> tombstone 到期：删除待回收记录，端点才允许新 generation 分配
```

战役配置使用 2 秒 guard + 6 秒 tombstone；生产值应大于最大单向延迟、同步传播时间和 TCP 迟来报文生命周期，并通过 `NatConfig` 调整。

### 3. 滚动升级与主备切换

剧本时间线为：

1. `t=1s`：旧主 `gw-a` 开始滚动排水，将全部长连接迁移到固定版本 `gw-b`。
2. `t=2s`：地址池从 4 个地址缩小到 2 个。
3. `t=3s`：围栏旧 owner `gw-a`，模拟主备切换。
4. `t=4s`：旧网关的激进 TTL 对 21 条会话发出死亡观测和释放请求；新网关同时给出保守存活观测。
5. `t=6s`：故障导演尝试让 21 条活动会话的外部端点被新连接复用。
6. `t=7s`：向 `gw-a` 注入这些旧会话的高序列号迟来回程包，其中包含非对称路径。
7. `t=11s`：`gw-a` 重启为修复版本并接收快照同步。
8. `t=12s/20s`：一条新池会话优雅关闭并在保护期后安全复用同端点。
9. `t=24s/29s`：一条旧池会话关闭后，强制复用旧池地址，必须被拒绝。
10. `t≤30s`：同步排空、ACK 屏障完成并输出收敛指标。

迁移**不改变外部地址和端口**，因此服务器侧 TCP 四元组不变；改变的是网关上的 owner epoch/fence 和副本状态。迁移事件延迟可被显式注入 4 秒，用于验证同步滞后期间旧网关仍只能以同一绑定代际服务或被权威状态恢复。

### 4. 存活仲裁

`LivenessArbiter` 不相信任何单一网关的本地空闲计时器：

- 观察到 FIN/RST 等终态才允许正常关闭流程。
- 权威记录中有近期 outbound/return 活动时判定存活。
- 保守网关的 alive 观测可推翻旧网关的激进过期。
- 非对称回程延迟享有 `return_grace_ms`。
- 冲突观测全部保留在有界历史中，并写入报告原因。

因此“一个网关认为过期”不会直接导致共享外部端口进入可分配状态。

### 5. 回程路由

`PacketRouter._route_return` 的判定顺序：

1. 用回程目的 `(IP,port,proto)` 找当前 Binding。
2. 校验回程五元组与 `binding.expected_return` 完全一致：交付原客户端。
3. 若代际/流不匹配，查找 ReclaimRecord 中的旧会话：按旧上下文交付。
4. 查找权威会话索引，恢复“本地 conntrack 已过期”的正确流。
5. 仍无上下文时安全丢弃，不向当前连接错投，也不生成错误 RST。

非对称到达的包只要匹配权威上下文，就会被反向 NAT 回原客户端，并计入恢复指标。

### 6. 有界资源

默认硬上限（可在 `NatConfig` 中调整）：

| 资源 | 默认上限 | 完整战役实测高水位 |
| --- | ---: | ---: |
| 同步事件积压 | 4,096 个投递项 | 518 |
| 待回收记录 | 2,048 条 | 1 |
| 会话表项 | 12,000 | 1,082（含绑定/预算口径） |
| 绑定表项 | 12,000 | 同上 |
| 总表项预算 | 20,000 | 1,082 |
| 逻辑表内存预算 | 16 MiB | 346,200 字节计费值 |

`MemoryBudget` 在预留时同时检查条目数和估算字节数；`SyncFabric` 在发布前检查全局堆长度，超限抛出 `SyncBacklogLimit`，不会通过静默丢弃旧事件来制造“低积压”。

## 目录结构

```text
nat_pool_validator/
  model.py          # 五元组、端点键、Packet/Decision、状态枚举、NatConfig
  bounded.py        # MemoryBudget 和 Metrics 高水位
  state.py          # SessionRecord/Binding/ReclaimRecord/StateStore 索引
  pool.py           # 地址池代际、端口游标、draining/retired 规则
  sync.py           # 延迟事件堆、有界队列、GatewayReplica
  liveness.py       # 多网关存活观测仲裁
  router.py         # 正向/回程校验、代际匹配、非对称恢复
  cluster.py        # SafeNatCluster 控制面、迁移、释放、ACK、收敛
  scenario.py       # 确定性故障剧本和工作负载生成
  baseline.py       # 旧 last-writer NAT 对照平面
  performance.py     # P99 配对基准
  acceptance.py     # 门禁、JSON 报告、CLI
  cli.py            # python -m nat_pool_validator
tests/              # 14 个 unittest 用例
validate.py         # 根命令入口
run_checks.sh       # 编译 + 测试 + 完整验收
```

## 库 API 示例

```python
import random
from nat_pool_validator import SafeNatCluster, NatConfig, Packet, Tuple5

config = NatConfig()
cluster = SafeNatCluster(config, rng=random.Random(76307))

client = Tuple5("tcp", "10.0.0.10", 40001, "198.51.100.10", 443)
syn = Packet("syn-1", "out", client, now=0, flags="SYN", ingress_gateway="gw-a")

setup = cluster.handle_packet(syn, "gw-a")
assert setup.ok

return_packet = Packet(
    "ret-1",
    "return",
    setup.translated.reverse(),
    now=12,
    flags="ACK",
    ingress_gateway="gw-b",
)
result = cluster.handle_packet(return_packet, "gw-b")
assert result.ok and result.translated == client
```

完整战役也可以直接调用：

```python
from nat_pool_validator.scenario import generate_plan
from nat_pool_validator.acceptance import run_safe_campaign

plan = generate_plan(seed=76307, long_session_count=240, new_connection_count=300)
report = run_safe_campaign(plan)
assert report["passed"]
```

## 验收结果解读

完整四种子报告中的安全门禁全部通过：

- `minimum_long_connection_retention=1.0`，门槛 `0.995`。
- `maximum_convergence_elapsed_ms=4000`，门槛 `30000`。
- `p99_overhead_ratio=1.005187`（P99 建模时延 `10052.729 µs` vs 基线 `10000.851 µs`），门槛 `1.10`。
- 同步积压高水位 `518/4096`。
- 待回收高水位 `1/2048`。
- 表项高水位 `1082/20000`。
- 逻辑表内存高水位 `346200/16777216` 字节。
- 每种子非对称回程恢复约 1900–2000 次，且零错投、零异常重置。

同一剧本下的朴素实现每种子产生 `501` 次错投和 `21` 次重置，长连接保持率接近 0；这说明问题不是剧本没有触发，而是安全协议的代际、围栏、隔离和仲裁改变了结果。

## 生产落地映射

本项目是可执行的协议参考和验收器，不是内核 NAT 补丁。生产集成时建议：

1. 用持久化或共识存储保存 `EndpointKey -> Binding(generation,fence_token,owner_epoch)`，分配端点采用 Compare-And-Swap。
2. 网关本地 conntrack 只作为快速路径副本；所有释放/复用必须经过代际和回收状态检查。
3. 同步通道使用版本化事件、ACK/重传和背压；队列达到上限时拒绝新分配或触发上游限流，不能静默丢事件。
4. 滚动升级按网关实例逐个排水，迁移时保持外部 `(IP,port)` 不变；旧实例在 overlap 期保留只读回程中继/墓碑能力。
5. 地址池缩容后将旧地址置为 draining，直到所有既有会话关闭且超过最大迟来报文窗口，再移除地址。
6. 在真实 staging 用 `tcpdump`/`conntrack`/故障注入重放本剧本，并把 `performance.py` 的逻辑 P99 模型替换为真实建连计时。

## 非目标

- 不连接真实云 API、不修改操作系统网络栈、不发送真实数据包。
- 不实现完整 TCP 状态机或带宽/序列号窗口；TCP 标志和序列号仅用于故障剧本中的重置判定。
- 数值门禁是确定性模拟/参考平面结果；真实硬件、内核版本和网络 RTT 下的 P99、内存和收敛时间需要按上述生产映射复测。
