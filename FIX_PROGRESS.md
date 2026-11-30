# LabProbe P0 修复进度（审查快照）

> 快照日期：2026-11-30
> 用途：供 `review/p0-hub-stability-20261130` 独立代码审查。
> 范围：仅 LabProbeHub、公共 LabRelay、LabProbeApp；不包含 ShinyaHub 私有源码、生产数据库、账号、Token、证书私钥或设备序列号。
> 本文件描述代码与现场取证状态，不表示 P0 已解决，也不构成真机验收结论。

## 1. 审查快照版本

| 组件 | 版本 | 源码依据 |
| --- | --- | --- |
| LabProbeHub | 0.14.24 | NAS 当前运行容器导出的 Python 文件 |
| 公共 LabRelay | 0.2.86 | BE72 当前运行 ARM64 二进制对应源码 |
| LabProbeApp | 0.14.19 / versionCode 363 | 当前 P0 修复工作树 |

Hub 线上文件清单及 SHA-256 见 `docs/review/live-source-manifest-20261130.json`。
Relay 运行二进制 SHA-256 为 `86c9b46913bf6c5ec9f9d1ee76eec5f67d693feec6da625f21ef035e1de5ea15`，与本地构建产物一致；源码修改时间早于二进制构建时间。

## 2. P0 故障现象

- BE72 Hub 工作进程持续占用约单核 100%，现场峰值约 110%–120%。
- 设备快照到达时，多个 HTTP 请求线程等待同一 `DurableDeviceHistory.ingest` 锁；现场曾观察到 45 个请求线程阻塞，进程线程数约 177。
- 大量客户端在 Hub 响应完成前主动断开，nginx 记录大量 499。
- App 登录失败或登录后路由器读取、IPv6、端口映射、UPnP、STUN 等业务不可用。
- 通过 VPN 使用内网地址可以建立连接，但功能仍受 Hub 内部串行等待影响，说明公网映射不是唯一根因。
- 多路由器环境下根 `/api/*` 会返回 `multi_router_path_required`；现场 App 必须使用 `/r/<routerId>/api/*`。

## 3. 已实施并热更新到线上的修复

### 3.1 0.14.10：设备快照有界后台合并

- Relay Hook 不再在 HTTP 请求线程中同步完成完整 ingest。
- Hook 立即返回 `received=true`、`queued=true`、`persisted=false`，以后台单飞队列处理。
- 队列只保留最新 pending 快照，使用 generation 与 processedGeneration 区分“已接收”和“已持久化”。
- fallback 是否重复由最近一次 Hook 持久化时间判断。
- 现场热更新后，请求线程阻塞消失，进程线程数由约 177 降至约 31–33。
- 相关回归覆盖队列合并、Hook 快速返回、持续处理最新快照。

### 3.2 0.14.11：缩短 SQLite 写锁范围

- `SQLiteStore.save()` 移除外层全局 Python 锁。
- JSON 编码移到事务外，写事务由 SQLite `BEGIN IMMEDIATE` 串行化。
- PASSIVE checkpoint 在文档锁外执行。
- 本地 8 线程、80 次并发写回归通过，revision 未丢失。
- 已热更新，但 CPU 未恢复到目标范围，P0 仍未关闭。

### 3.3 重复持久化与热点读取收敛

- `router_compat` 的只读 RPC 投影不再重复写设备档案、设备状态和 Hub 状态。
- 设备水合在同一轮处理中复用已加载的 state/archive，避免逐设备重复读取。
- 设备档案写入增加时间间隔，避免每个快照都重写大档案。
- `/health` 改为进程级存活检查，启动时缓存数据库与配置状态，不再每次请求实时扫库。
- 本地 `/health` 响应由约 1–5 秒降至约 5–115 毫秒；公网响应也明显缩短。

### 3.4 多路由与官方账号状态

- 单路由器注册表允许根 `/api/*` 使用该路由器管理 Token；多路由器仍要求 `/r/<routerId>/api/*`。
- 官方账号身份未知映射为 `checking`，`identity_pending` 参与最终状态计算。
- 已加入单路由器根路径兼容回归测试。

### 3.5 App 连接与实时链路取证

- 现场 Token 与 BE72 配置哈希完全匹配。
- 使用 `/r/<routerId>` 后路由错误消失。
- WebSocket 服务端握手、首帧和 25 秒 ping/pong 使用与 App 相同的 OkHttp 4.12.0 验证通过。
- 上述结果只证明实时链路可用，不表示 App 登录及业务初始化已恢复。

### 3.6 0.14.23–0.14.24：归档压缩与低价值轮询收敛

- py-spy 定位到 `device_archive.json` 实际为 90,126,503 字节；377 条 IPv6 记录的 `source` 字段异常膨胀到约 65 KB/条，5 秒设备同步和 Relay push 反复解析整份档案。
- `normalize_ipv6_records()` 现在限制 `source=128`、`state=32`、`dev=64`；`load_device_archive()` 对旧档案执行一次压缩，`save_device_archive()` 阻止再次写入膨胀记录。
- BE72 现场档案已从 90,126,503 字节压到 174,244 字节，377 条记录全部保留；Hub 数据库文档总量从约 155 MB 降到约 57 MB。
- STUN 原生映射/防火墙绑定只在内容变化时写库；Agent 心跳触发的原生规则对账限制为 15 秒一次，避免每个状态帧都读库、RPC 和更新 WireGuard。
- 现场 CPU 由约 115% 降到分钟级平均约 18%–22%，最低约 5%；BE72 工作进程 30 秒采样平均约 16.3%，仍未达到空闲 <5%、正常采集 <15% 的验收目标，P0 不关闭。
- 0.14.24 热更新后最近 5 分钟 nginx 499 为 0；此前 0.14.23 为 10 次/5 分钟。
- 同机 API 复测：`/api/status` 37.9 ms，`/api/sync/snapshot` 615.4 ms / 1.46 MB，`/api/events` 567.9 ms / 1.27 MB；此前完整快照约 5.9–6.6 秒 / 9.7 MB。
- 审查分支最新提交已移除两个辅助脚本中的硬编码凭据，改为环境变量注入；旧提交历史未改写，相关密码仍应按已泄露处理并轮换。
- 0.14.23/0.14.24 均采用备份、编译校验、重启、健康检查和失败回滚脚本热更新。

### 3.7 Relay 0.2.85–0.2.86 与 IPv6 连接数

- 0.2.85 增加 `/proc/net/nf_conntrack` IPv6 计数回退，但现场仍为 0。
- 进一步定位到原生 `fast` 帧合成只回填 IPv4，`telemetry_from_fast()` 先把缺失 IPv6 固定为 0，本地 conntrack 值没有进入最终 payload。
- 0.2.86 同时检测缺失 IPv4/IPv6 并分别回填；BE50 仍在出口移除 IPv6 能力字段。
- BE72 真实 IPv6 下载期间，`ipv6Connections` 从 23 变化到 62，IPv4 同期从 110 变化到 97；`connectionsEpochMs` 同步推进。
- 升级脚本在 Hub 已成功下发命令和安装脚本后，不再因一次瞬时 `test-hub` 失败误回滚；0.2.86 现场升级状态为 `ready`。

### 3.8 App 0.14.19 实时展示修复

- 网速展示保持 1 秒平滑节奏；趋势记录改为读取 `renderRouter()` 同一份显示值。
- 修复趋势首点因 `Long.MIN_VALUE` 溢出被丢弃的真实缺陷；15 分钟保留窗口在 1 Hz 下最多 901 点。
- 相同 `sampleEpochMs` 下允许新的 `connectionsEpochMs`、`slowEpochMs` 更新连接数和慢字段，不伪造 Fast 新样本。
- IPv4/IPv6 会话未知或过期记为 `-1`，UI 显示 `--`；BE50 不支持 IPv6 时显示“不支持”。
- 聚焦 12 项与全量 863 项单元测试通过，Debug APK 构建成功；当前 ADB 无可用设备，未完成真机 UI 验收。

## 4. 现场性能取证摘要（已脱敏）

| 取证项 | 结果 | 解释 |
| --- | --- | --- |
| py-spy 线程栈 | 45 个请求线程停在设备 ingest `RLock` | 直接导致请求线程堆积 |
| 0.14.10 热更新后线程数 | 约 31–33 | 有界后台合并消除了请求线程堆积 |
| 0.14.11 热更新后 CPU | 仍约单核 100% | 锁范围优化有效但未消除计算与读放大 |
| py-spy CPU 热点 | IPv6 重复评分、SQLite load/connect、`api_router_push`、设备水合、ingest、TCP deliver、儿童守护 JSON 读取 | 下一轮应基于调用链定位，不再盲目扩大重构 |
| `/health` | 由秒级降至毫秒级 | 实时扫库是已确认的独立阻塞源 |
| 499 | 客户端在 Hub 响应完成前断开 | 需继续定位具体慢接口与重复请求 |
| WebSocket | 25 秒长连接验证通过 | 服务端实时链路不是当前首要阻塞点 |

## 5. 未纳入本审查分支的未部署实验

以下内容只存在于原开发工作树，未部署到 NAS，本分支以线上文件为准，未纳入：

- `hub.py` 中 IPv6 记录“单次评分后复用”的 ranking 实验。
- `stun_service.py`、`wireguard_service.py` 的本地未部署实验及对应测试改动。
- App 旧分支 `release/0.14.8-speedtest`；审查分支使用最新 0.14.16/360 集成提交。

## 6. 仍未解决的 P0 项

- Hub 工作进程持续高 CPU。
- 大量 499 的完整接口分布与产生慢响应的根因。
- App 登录失败、登录后初始化阻塞及各项业务不可用。
- 登录是否错误串行依赖路由器 RPC、Relay 在线、全量同步、能力探查、历史处理、官方账号、MQTT/WebSocket。
- STUN Agent 离线/规则未下发或执行失败。
- WireGuard 公网 UDP 握手未验收。
- TCP 峰值测试仍存在命令超时反馈。

## 7. 独立审查优先级

1. 先恢复 Hub 基础服务与 App 登录：鉴权成功后应进入主界面，其他数据独立加载。
2. 用 ADB 抓取启动、鉴权、初始化的完整请求链，标注耗时、状态码、重复请求和取消关系。
3. 核对 499 的具体接口、线程栈与客户端断开时机。
4. 针对已确认的 CPU 热点做最小改动，验证真实请求链。
5. 保持安全边界：不跳过 Token、不伪造成功、不清空数据库、不删除历史、不增加高频重试、不做无关重构。

## 8. 验证状态

- 已执行：NAS 线上文件导出与 SHA-256 清单核对、Relay 二进制哈希核对、相关本地 mock 回归、现场热更新与线程数/CPU/响应耗时观察。
- 未执行：本审查分支上传后的全量重复测试、正式 APK 打包、Docker 镜像构建、正式发布。
- 真机未验收：App 完整登录与业务恢复、WireGuard 公网握手、TCP 峰值端到端、STUN 新规则现场执行。
