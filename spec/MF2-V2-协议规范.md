# MF2 V2 协议规范
#规范主源维护于：https://www.clarlan.com/mf2/spec
#GitHub 仓库内为同步副本。

> **文档名称**：MF2 V2 Protocol Specification  
> **容器标识**：`MZW2`  
> **文件扩展名**：`.mf2`  
> **协议版本**：V2  
> **文档版本**：1.0.2  
> **发布日期**：2026-12-04  
> **文档状态**：稳定协议规范  
> **适用实现**：MazeFile MF2 V2 浏览器参考实现、MazeFile.MF2 2.0.1 及兼容实现

## 1. 免责声明

MF2 V2 是一项自定义文件封装与加密协议，不是由 IETF、ISO、NIST 或其他标准组织制定的标准，也未因采用标准密码组件而自动成为行业标准。

**截至本文档发布时，MF2 V2 的整体协议、自研 MazeWeave 结构及其参考实现尚未经过独立第三方密码学审计。** 固定测试向量、随机往返测试、可逆性测试、雪崩现象观察及篡改拒绝测试只能用于验证实现一致性与部分功能行为，不能构成密码安全性证明。

MazeWeave、xorshift128 控制带、动态路径、Feistel 门、通道移位和镜像折叠属于原创可逆结构，**不得单独被视为已经完成密码分析的安全原语**。MF2 V2 的基础保密性与完整性边界由 XChaCha20、HKDF-SHA-256 和 HMAC-SHA-256 等标准组件承担。即使 MazeWeave 被完全逆转，攻击者仍应只获得标准内核密文与认证标签，而不能据此绕过加密或认证。

本协议不承诺抵抗以下攻击或场景：

- 已控制客户端设备的攻击者提取内存中的主密钥、子密钥或明文；
- 修改、补丁或替换客户端程序逻辑；
- 在合法解密后转储明文；
- 在没有外部可信状态的情况下完整回滚到旧版本合法文件；
- 侧信道、故障注入、恶意运行环境或操作系统层面的攻击；
- 用户误用低熵口令、泄露密钥或不安全地保存密钥；
- 因实现缺陷、随机数发生器失效或运行环境不安全造成的影响。

MF2 V2 可用于游戏文件、存档及一般数据的机密性与完整性保护，但**不应被描述为能够单独、彻底阻止单机游戏作弊的方案**。实际产品仍应结合密钥管理、完整性策略、版本管理、反回滚机制及必要的安全设计。

使用者应自行评估协议与实现是否适合其威胁模型。作者及贡献者在适用法律允许的范围内，不对因使用、误用或无法使用本协议及参考实现而产生的直接或间接损失承担责任。

## 目录

1. [免责声明](#1-免责声明)
2. [总体说明](#2-总体说明)
3. [规范性术语与基础约定](#3-规范性术语与基础约定)
4. [密钥与随机参数](#4-密钥与随机参数)
5. [密钥派生](#5-密钥派生)
6. [MZW2 容器格式](#6-mzw2-容器格式)
7. [标准密码内核](#7-标准密码内核)
8. [MazeWeave 规范](#8-mazeweave-规范)
9. [加密流程](#9-加密流程)
10. [解密与认证流程](#10-解密与认证流程)
11. [错误处理](#11-错误处理)
12. [实现要求](#12-实现要求)
13. [安全注意事项](#13-安全注意事项)
14. [测试向量](#14-测试向量)
15. [兼容性与版本策略](#15-兼容性与版本策略)
16. [一致性检查清单](#16-一致性检查清单)
17. [参考资料](#17-参考资料)
18. [文档变更记录](#18-文档变更记录)

## 2. 总体说明

### 2.1 名称约定

| 名称 | 含义 | 是否进入线上协议 |
|---|---|---:|
| `MF2` | 产品、算法架构及公开 API 的正式名称 | 否 |
| `V2` | 当前协议与实现的代际编号 | 是，体现于版本字段和域分离字符串 |
| `MZW2` | 文件头中的四字节内部容器标识 | 是 |
| `.mf2` | 对外使用的文件扩展名 | 否，仅是文件命名约定 |
| `MazeWeave` | 外覆在标准内核密文与标签上的原创可逆编织层 | 是 |

V2 只用于区分协议和实现版本，不应被追加为正式 C# 公开类型名。例如，公开入口应使用 `MF2`，而不是 `Mf2V2`。

### 2.2 设计目标

MF2 V2 旨在同时实现以下目标：

1. 使用成熟密码组件建立基础安全边界；
2. 使用 MazeWeave 提供具有原创性、可逆性和可视化潜力的文件变换结构；
3. 对文件内容、元数据、长度、轮数、路径和顺序提供认证；
4. 在认证及可选元数据检查全部通过之前，不计算或返回候选明文；
5. 使不同语言实现能够逐字节互操作；
6. 提供明确、可测试、可扩展但不允许静默降级的容器格式。

### 2.3 非目标

MF2 V2 不试图：

- 用自研结构替代成熟密码原语；
- 将 MazeWeave 的轮数解释为可量化的密码安全强度；
- 提供口令哈希、口令强度评估或口令恢复功能；
- 提供数字签名、不可否认性或公钥密钥交换；
- 在单机客户端中隐藏一个攻击者永远无法提取的密钥；
- 提供反回滚、远程证明或可信执行能力；
- 在当前参考格式中提供常量内存流式处理。

### 2.4 架构概览

MF2 V2 使用两层结构：

```text
┌─────────────────────────────────────────────────────────────┐
│ MZW2 明文头部                                               │
│ Magic / Salt / Nonce / MazeSeed / Version / Metadata / ... │
├─────────────────────────────────────────────────────────────┤
│ MazeWeave 编织负载                                          │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ XChaCha20 Ciphertext                                   │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ HMAC-SHA-256 Tag（32 字节）                            │ │
│ └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

加密顺序：

```text
输入 32 字节主密钥与明文
→ 生成随机 Salt、Nonce、MazeSeed
→ HKDF 派生加密、认证、迷宫三把独立子密钥
→ XChaCha20 加密明文
→ 对完整明文头部与原始密文计算 HMAC-SHA-256
→ 拼接 ciphertext || tag
→ 对整体执行 MazeWeave
→ 输出 MZW2 封装
```

解密顺序：

```text
检查容器格式、版本、长度、轮数和保留字段
→ 派生三把子密钥
→ 逆转 MazeWeave
→ 恢复原始密文与 Tag
→ 验证 HMAC-SHA-256
→ 核对可选期望 FileType 与 AppData
→ 全部通过后执行 XChaCha20 解密
→ 返回明文与已认证元数据
```

## 3. 规范性术语与基础约定

### 3.1 规范性术语

本文档中的关键词应按以下方式理解：

- **必须（MUST）**：绝对要求；
- **禁止（MUST NOT）**：绝对禁止；
- **应当（SHOULD）**：通常应遵守，存在已知的特殊原因时可以偏离；
- **不应当（SHOULD NOT）**：通常不应执行，存在已知的特殊原因时可以例外；
- **可以（MAY）**：可选项；
- **推荐（RECOMMENDED）**与**应当**同义；
- **不推荐（NOT RECOMMENDED）**与**不应当**同义。

这些词只有在上述规范性语境中才具有要求含义。其解释参考 RFC 2119 与 RFC 8174。

### 3.2 数据类型与字节序

- 所有多字节无符号整数均使用**小端序**，除非某算法自身另有规定。
- `uint8`、`uint32le`、`uint64le` 分别表示 8 位无符号整数、小端 32 位无符号整数和小端 64 位无符号整数。
- `||` 表示字节串直接拼接。
- `XOR` 表示按位异或。
- `rotl32(x, n)` 表示 32 位循环左移；`rotr32(x, n)` 表示 32 位循环右移。
- `rotl8(x, n)` 表示 8 位循环左移。
- `a[i..j)` 表示从偏移 `i` 开始、到偏移 `j` 之前结束的半开区间。
- 所有数组偏移均从 `0` 开始，长度单位为字节。
- SHA-256 内部字节序遵循 SHA-256 标准，不受容器小端约定影响。

### 3.3 常量

| 常量 | 值 | 说明 |
|---|---:|---|
| `KeySize` | 32 | 主密钥及子密钥长度 |
| `SaltSize` | 16 | HKDF Extract 使用的随机 Salt |
| `NonceSize` | 24 | XChaCha20 Nonce |
| `MazeSeedSize` | 16 | MazeWeave 公共随机种子 |
| `FileTypeSize` | 4 | 文件类型字段长度 |
| `AppDataSize` | 16 | 应用数据字段长度 |
| `TagSize` | 32 | HMAC-SHA-256 标签长度 |
| `HeaderSize` | 96 | 明文头部总长度 |
| `Overhead` | 128 | 相对明文增加的固定字节数 |
| `MazeTileSize` | 256 | MazeWeave 独立编织单元长度 |
| `MinMazeRounds` | 2 | 最少 MazeWeave 轮数 |
| `MaxMazeRounds` | 12 | 最多 MazeWeave 轮数 |
| `DefaultMazeRounds` | 6 | 默认 MazeWeave 轮数 |

## 4. 密钥与随机参数

### 4.1 主密钥

> **密钥安全要求：主密钥必须是 32 字节高熵随机密钥，不是人类可直接记忆的口令。不得把短口令截断、补零或重复后冒充主密钥。**

实现 **必须** 使用操作系统或运行环境提供的密码学安全随机数发生器生成主密钥。例如：

- 浏览器：`crypto.getRandomValues()`；
- .NET：`RandomNumberGenerator`；
- 其他环境：等效的操作系统 CSPRNG。

实现 **禁止**：

- 在协议或示例之外硬编码正式主密钥；
- 使用空密钥、全零密钥或固定测试密钥作为默认生产密钥；
- 使用普通伪随机数、时间戳、文件名或用户 ID 直接生成主密钥；
- 将用户输入的短口令直接截断、补零或重复为 32 字节后使用。

如果需要支持口令，**必须**在 MF2 V2 之外先使用 Argon2id 或 scrypt 等专用口令派生函数生成高熵密钥。Argon2id 或 scrypt 的参数、Salt 和编码格式不属于当前 MZW2 V2 容器规范，不应静默塞入保留字段。

### 4.2 每次加密的随机参数

每次正常加密 **必须** 独立生成：

- 16 字节随机 `Salt`；
- 24 字节随机 `Nonce`；
- 16 字节随机 `MazeSeed`。

固定 Salt、Nonce 或 MazeSeed **只能**用于明确的测试、调试或确定性测试向量模式，不得作为正常生产加密的默认行为。

更换 MazeSeed 不能修复同一主密钥下 Salt／Nonce 重用造成的风险。实现不得把 MazeWeave 当作隐藏标准内核参数重用的手段。

## 5. 密钥派生

### 5.1 域分离字符串

以下字符串均为精确 ASCII 字节串，不包含额外的终止零，除非明确写出 `\0`：

```text
ENC_INFO  = "MF2_V2/encryption-key/v1"
AUTH_INFO = "MF2_V2/authentication-key/v1"
MAZE_INFO = "MF2_V2/maze-key/v1"
```

### 5.2 HKDF Extract

```text
PRK = HMAC-SHA-256(
    key  = Salt,
    data = MasterKey
)
```

其中 `MasterKey` 为 32 字节主密钥，`Salt` 为头部中的 16 字节 Salt，`PRK` 为 32 字节中间密钥。

### 5.3 HKDF Expand

三把子密钥按 HKDF-SHA-256 Expand 分别派生：

```text
EncryptionKey =
    HKDF-Expand(PRK, "MF2_V2/encryption-key/v1", 32)

AuthenticationKey =
    HKDF-Expand(PRK, "MF2_V2/authentication-key/v1", 32)

MazeKey =
    HKDF-Expand(PRK, "MF2_V2/maze-key/v1", 32)
```

三把子密钥用途固定，**禁止**交叉使用。域分离字符串在 V2 内不可修改。

中间密钥和子密钥在实现允许时 **应当** 在使用后清零；但实现不得宣称 JavaScript 等带垃圾回收和不可控复制语义的环境能够提供绝对可靠的内存擦除。

## 6. MZW2 容器格式

### 6.1 总体布局

```text
MZW2 Header（96 字节，明文）
|| MazeWeave(Ciphertext || Tag)
```

设明文长度为 `P`，则：

```text
CiphertextLength = P
InnerBodyLength  = P + 32
PackageLength    = 96 + P + 32
                 = P + 128
```

### 6.2 头部字段

| 偏移 | 长度 | 字段 | 编码及要求 |
|---:|---:|---|---|
| 0 | 4 | `Magic` | 固定 ASCII `MZW2`，Hex：`4d5a5732` |
| 4 | 16 | `Salt` | 随机 Salt |
| 20 | 24 | `Nonce` | 随机 XChaCha20 Nonce |
| 44 | 16 | `MazeSeed` | 随机 MazeWeave 种子 |
| 60 | 4 | `Version` | 固定 `02 00 00 00` |
| 64 | 4 | `FileType` | 应用定义的四字节类型 |
| 68 | 8 | `PlaintextLength` | `uint64le`，必须等于实际明文字节数 |
| 76 | 16 | `AppData` | 应用定义的附加数据 |
| 92 | 1 | `MazeRounds` | 整数，范围 2–12 |
| 93 | 1 | `Flags` | V2 中必须为 `00` |
| 94 | 2 | `Reserved` | V2 中必须为 `00 00` |
| 96 | `P + 32` | `WovenBody` | 编织后的原始密文与 Tag |

### 6.3 默认元数据

通用参考实现默认使用：

```text
FileType = ASCII("SAVE") = 53 41 56 45
AppData  = 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

应用可以使用其他值，但必须保证加密方和解密方对含义达成一致。FileType 和 AppData 没有全局注册表，也不应被解释为 MIME 类型。

### 6.4 严格解析要求

解密实现 **必须** 拒绝：

- 总长度小于 128 字节的输入；
- Magic 不等于 `MZW2`；
- Version 不等于 `02 00 00 00`；
- `PlaintextLength != PackageLength - 128`；
- MazeRounds 不在 2–12 内；
- Flags 或 Reserved 非零；
- 超出实现安全处理能力的输入。

文件扩展名 **不得** 被用作格式有效性的判断依据。`.mf2` 只是命名约定；内部 Magic、Version 和完整认证才决定文件是否可接受。

## 7. 标准密码内核

### 7.1 XChaCha20 加密

XChaCha20 使用 HChaCha20 与 IETF ChaCha20 构造：

```text
Subkey = HChaCha20(EncryptionKey, Nonce[0..16))
Nonce12 = 00 00 00 00 || Nonce[16..24)
```

ChaCha20 初始块计数器为 `1`，使用 20 轮标准 ChaCha 核心：

```text
Ciphertext = XChaCha20-XOR(
    EncryptionKey,
    Nonce,
    Plaintext,
    InitialCounter = 1
)
```

不添加填充，密文长度与明文长度相同。空明文对应空密文，但仍具有完整 32 字节 Tag 和 128 字节封装开销。

计数器为 32 位且从 1 开始，因此单条消息最多可使用 `2^32 - 1` 个 64 字节块。实现 **必须** 在超出密码算法或其自身安全索引范围之前拒绝加密，不得允许计数器回绕。

### 7.2 HMAC-SHA-256 认证

认证域分离字符串为：

```text
AUTH_DOMAIN = ASCII("MF2_V2/EtM/v1" || 00)
```

其中字符串末尾包含一个实际的零字节。

Tag 计算如下：

```text
Tag = HMAC-SHA-256(
    key = AuthenticationKey,
    data = AUTH_DOMAIN || Header[0..96) || Ciphertext
)
```

认证范围 **必须** 包含：

- Magic；
- Salt、Nonce、MazeSeed；
- Version；
- FileType；
- PlaintextLength；
- AppData；
- MazeRounds；
- Flags；
- Reserved；
- 未执行 MazeWeave 的原始 Ciphertext。

MazeWeave 本身不位于 Tag 之外形成第二个独立安全层；它只变换已经认证的 `Ciphertext || Tag`。由于逆向变换依赖已认证头部中的 MazeSeed 和 MazeRounds，对编织负载的修改会在恢复后导致密文或 Tag 改变，最终无法通过 HMAC。

实现 **应当** 使用增量 HMAC 处理域、头部和密文，避免为认证额外拼接完整大文件副本。是否采用增量接口不影响线上字节格式。

### 7.3 标签比较

解密实现 **必须** 重新计算 Tag，并将计算值与恢复出的 32 字节 Tag 完整比较。

- 应使用恒定时间或等效的无提前退出字节比较；
- 长度必须为 32 字节；
- 任何差异均视为认证失败；
- 禁止先返回部分明文、事后再检查 Tag。

在 JavaScript 等环境中，恒定时间比较写法不能构成对底层 JIT 执行时序的绝对保证，实现者不应据此夸大侧信道防护能力。

## 8. MazeWeave 规范

### 8.1 定位与安全边界

MazeWeave 是独立的可逆字节编织层，提供原创路径、数据重排与可视化结构。它不是 MF2 V2 的唯一安全边界。

实现者 **必须** 假设攻击者能够完整理解、复现并逆转 MazeWeave。即使如此，标准内核仍应保证攻击者不能仅凭该能力伪造合法文件或恢复明文。

MazeWeave 轮数只改变编织工作量与结构复杂度，**不得**将“12 轮”宣传为比 XChaCha20 更强的密码安全等级。

### 8.2 单元划分

输入为 `Ciphertext || Tag`，长度至少为 32 字节。

MazeWeave 将输入按顺序划分为 256 字节 Tile：

```text
Tile 0: Body[0..256)
Tile 1: Body[256..512)
...
```

最后一个 Tile 可以为 1–256 字节。TileIndex 从 `0` 开始，以 `uint32le` 编码。不同 Tile 独立生成控制带，不跨 Tile 扩散。

核心处理流水线：

```text
// MazeWeave 正向：路径门 → 通道移位 → 镜像折叠
// MazeUnweave 逆向：镜像折叠 → 逆通道移位 → 逆路径门

for tile in tiles:
    for round = 0 .. MazeRounds - 1:
        PathLayer(tile, tileIndex, round)
        LaneLayer(tile, tileIndex, round)
        MirrorLayer(tile, tileIndex, round)
```

逆向处理顺序：

```text
for tile in tiles:
    for round = MazeRounds - 1 .. 0:
        MirrorLayer(tile, tileIndex, round)
        InverseLaneLayer(tile, tileIndex, round)
        InversePathLayer(tile, tileIndex, round)
```

MirrorLayer 是自逆操作，因此正逆向调用相同。

### 8.3 阶段编号

| 阶段 | `phase` 值 |
|---|---:|
| PathLayer | 1 |
| LaneLayer | 2 |
| MirrorLayer | 3 |

Round 从 `0` 开始。Phase 使用一个字节编码。

### 8.4 控制带消息

每个 Tile、Round、Phase 独立计算：

```text
ControlDigest = HMAC-SHA-256(
    key = MazeKey,
    data =
        ASCII("MF2_V2/MazeWeave/step/v1" || 00)
        || MazeSeed
        || uint32le(TileIndex)
        || uint8(Round)
        || uint8(Phase)
        || uint32le(TileLength)
)
```

域分离字符串末尾包含一个实际零字节。所有字段必须按上述顺序拼接，不得添加额外长度、对齐或终止字节。

### 8.5 xorshift128 控制带

设摘要 `D = ControlDigest`，`read32le(D, n)` 表示从偏移 `n` 读取小端 32 位整数：

```text
x = read32le(D,  0) XOR read32le(D, 16) XOR 0x6d617a65
y = read32le(D,  4) XOR read32le(D, 20) XOR 0x77656176
z = read32le(D,  8) XOR read32le(D, 24) XOR 0x4d463256
w = read32le(D, 12) XOR read32le(D, 28) XOR 0x32000000

if (x OR y OR z OR w) == 0:
    w = 0x6d617a65
```

每次 `next()` 返回一个 32 位控制字：

```text
t = x XOR (x << 11)
x = y
y = z
z = w
w = w XOR (w >> 19) XOR t XOR (t >> 8)
return w
```

所有运算均限制为无符号 32 位。左移溢出的高位直接丢弃，右移为逻辑右移。控制带只负责可逆结构的确定性控制，不被定义为独立 CSPRNG。

### 8.6 Feistel 门函数

对输入字节 `value` 和控制字 `control`：

```text
// 8.6 Feistel 门函数
F(value, control):
    z = value XOR (control & 0xff)
    z = (z * 0x5d + ((control >> 8) & 0xff)) mod 256
    z = z XOR rotl8(z, (control >> 16) & 7)
    z = z XOR ((control >> 24) & 0xff)
    return z & 0xff
```

对两个位置 `a`、`b` 的字节 `(L, R)`，单次门操作定义为：

```text
Gate(L, R, control) = (R, L XOR F(R, control))
```

正向 PathLayer 对每个相邻路径位置执行两次：

```text
(L, R) = Gate(L, R, control)
(L, R) = Gate(L, R, rotl32(control, 13))
```

逆向时按相反控制字顺序恢复：

```text
InverseGatePair(L, R, control):
    L, R = R XOR F(L, rotl32(control, 13)), L
    L, R = R XOR F(L, control), L
    return L, R
```

实现应通过固定向量确认字节赋值顺序，避免使用已经更新的值计算旧值。

### 8.7 动态蛇形路径 PathLayer

对长度 `n` 的 Tile：

1. 使用 Phase 1 创建控制带；
2. 从偏移 `0` 开始，每最多四个字节划分为一组；
3. 每组读取一个控制字 `c`；
4. 根据控制字生成组内反向与旋转移位；
5. 将各组结果依次连接为 `path`；
6. 路径生成后，再读取 `n - 1` 个控制字作为相邻门控制字。

单组生成规则：

```text
// 8.7 单组动态路径生成
groupLength = min(4, n - start)
reverse = (control & 1) != 0
rotation = groupLength > 1
    ? ((control >> 1) mod groupLength)
    : 0

for i = 0 .. groupLength - 1:
    groupIndex = (i + rotation) mod groupLength
    groupOffset = reverse
        ? groupLength - 1 - groupIndex
        : groupIndex
    path.append(start + groupOffset)
```

正向门操作：

```text
for i = 0 .. n - 2:
    ApplyForwardGatePair(path[i], path[i + 1], controls[i])
```

逆向门操作：

```text
for i = n - 2 .. 0:
    ApplyInverseGatePair(path[i], path[i + 1], controls[i])
```

当 `n < 2` 时，不执行门操作，也不读取门控制字。

### 8.8 四通道旋转移位 LaneLayer

使用 Phase 2 创建控制带。通道由索引模 4 决定：

```text
Lane 0: 0, 4, 8, 12, ...
Lane 1: 1, 5, 9, 13, ...
Lane 2: 2, 6, 10, 14, ...
Lane 3: 3, 7, 11, 15, ...
```

按 `lane = 0, 1, 2, 3` 的顺序处理。若通道为空，则跳过且不读取控制字；否则：

```text
// 8.8 四通道独立旋转移位
count  = 该通道元素数量
offset = next() mod count
values = 该通道变换前的顺序副本
```

正向：

```text
data[lane + 4 * ((i + offset) mod count)] = values[i]
```

逆向：

```text
data[lane + 4 * i] = values[(i + offset) mod count]
```

逆向操作中的 `values` 同样必须取自当前 LaneLayer 逆向处理前的通道状态。

### 8.9 镜像条件折叠 MirrorLayer

使用 Phase 3 创建控制带：

```text
// 8.9 镜像条件折叠（自逆）
for i = 0 .. floor(n / 2) - 1:
    if next() & 1 != 0:
        swap(data[i], data[n - 1 - i])
```

奇数长度 Tile 的中间字节保持不动。该层正向与逆向完全相同。

## 9. 加密流程

符合规范的加密器 **必须** 按以下逻辑处理：

```text
Encrypt(MasterKey, Plaintext, Options):
    验证 MasterKey 长度为 32
    验证 MazeRounds 为 2..12 的整数
    验证 FileType 长度为 4，AppData 长度为 16
    生成或显式接收测试用 Salt、Nonce、MazeSeed，并验证长度
    验证 Plaintext 长度不超出算法及实现限制

    Header = MZW2 头部，所有保留字节写零
    Keys = DeriveKeys(MasterKey, Salt)

    Ciphertext = XChaCha20-XOR(
        Keys.EncryptionKey,
        Nonce,
        Plaintext,
        InitialCounter = 1
    )

    Tag = HMAC-SHA-256(
        Keys.AuthenticationKey,
        AUTH_DOMAIN || Header || Ciphertext
    )

    InnerBody = Ciphertext || Tag
    WovenBody = MazeWeave(
        InnerBody,
        Keys.MazeKey,
        MazeSeed,
        MazeRounds
    )

    return Header || WovenBody
```

正常加密中的 Salt、Nonce 和 MazeSeed 必须安全随机。只有测试模式可以显式固定这些参数。

## 10. 解密与认证流程

### 10.1 标准流程

```text
Decrypt(MasterKey, Package, OptionalExpectations):
    验证 MasterKey 长度为 32
    严格检查 Magic、Version、总长度、声明长度、轮数和保留字段

    从 Header 读取 Salt、Nonce、MazeSeed、FileType、AppData
    Keys = DeriveKeys(MasterKey, Salt)

    InnerBody = MazeUnweave(
        Package.WovenBody,
        Keys.MazeKey,
        MazeSeed,
        MazeRounds
    )

    Ciphertext = InnerBody[0 .. InnerBodyLength - 32)
    ExpectedTag = InnerBody[InnerBodyLength - 32 ..)

    ActualTag = HMAC-SHA-256(
        Keys.AuthenticationKey,
        AUTH_DOMAIN || Header || Ciphertext
    )

    如果 ActualTag 与 ExpectedTag 不相同：
        返回认证失败，不计算明文

    如果调用者提供 ExpectedFileType：
        比较 FileType 与 ExpectedFileType，不匹配则失败，不计算明文

    如果调用者提供 ExpectedAppData：
        比较 AppData 与 ExpectedAppData，不匹配则失败，不计算明文

    Plaintext = XChaCha20-XOR(
        Keys.EncryptionKey,
        Nonce,
        Ciphertext,
        InitialCounter = 1
    )

    return Plaintext 与已认证元数据
```

### 10.2 认证与元数据检查顺序

> **认证顺序要求：任何实现都不得在 HMAC 与期望元数据检查通过之前计算、暴露或下载候选明文。**

顺序是协议的强制安全要求：

1. 验证 HMAC；
2. 核对调用者提供的期望元数据；
3. 最后计算明文。

实现 **禁止**：

- 在认证前返回或下载明文；
- 为了提前识别文件类型而信任未认证元数据；
- 先解密到调用者可访问的位置，再异步验证；
- 元数据不匹配时仍返回“仅供参考”的候选明文；
- 将 MazeWeave 可逆性误认为完整性验证。

### 10.3 文件写入要求

文件 API **必须** 在认证、期望元数据检查和解密全部成功后，才向目标文件写入明文。

推荐流程为：

```text
读取封装 → 完整验证与解密 → 写临时文件 → 刷新并关闭 → 原子替换目标文件
```

实现应避免在失败后留下看似成功的目标明文文件。

## 11. 错误处理

实现可以区分内部错误类型，但面向不可信调用者时，不应泄露超出必要范围的秘密信息。

| 类别 | 典型原因 | 是否允许返回明文 |
|---|---|---:|
| 格式错误 | Magic、版本、长度、轮数、保留字段非法 | 否 |
| 参数错误 | 密钥长度、选项长度或输入类型非法 | 否 |
| 认证失败 | 密钥错误、密文或头部被修改、Tag 不匹配 | 否 |
| 元数据不匹配 | 已认证 FileType／AppData 与调用者期望不同 | 否 |
| 资源限制 | 输入过大、内存不足、平台长度限制 | 否 |
| 系统错误 | 文件读取、写入或随机数发生器失败 | 否 |

生产应用可以将认证失败统一显示为：

```text
认证失败：密钥错误，或文件内容、路径、顺序、长度曾被改动。
```

调试日志不得记录主密钥、子密钥、完整明文或可直接恢复这些秘密的数据。

## 12. 实现要求

### 12.1 互操作要求

兼容实现 **必须**：

- 使用完全一致的域分离 ASCII 字符串；
- 使用规定的字段偏移、长度、字节序和计数器；
- 对完整头部及原始密文计算 HMAC；
- 在 MazeWeave 中包含 Tag；
- 保持控制带字段顺序、Round 与 Phase 编号不变；
- 对无符号 32 位移位和溢出采取一致语义；
- 通过本文档固定测试向量；
- 拒绝未知版本，不得静默降级为其他协议。

### 12.2 性能与内存

当前参考格式不是常量内存流式容器。解密需要先逆转编织负载、认证完整密文，再生成明文，因此通常需要与输入规模相关的内存。

实现 **应当**：

- 使用增量 HMAC，避免完整认证输入拼接；
- 复用 ChaCha 块工作区；
- 对 MazeWeave 使用原地 Tile 变换和固定工作区；
- 避免每 64 字节块、每 Tile、每轮产生不必要的堆分配；
- 在创建明文缓冲区和写目标文件之前完成认证；
- 对不可信大文件设置明确的资源上限。

这些优化 **不得** 改变线上格式或处理顺序。

### 12.3 浏览器实现

浏览器参考实现应当：

- 在本地内存中完成加解密；
- 使用 `crypto.getRandomValues()`；
- 不上传文件、密钥或明文；
- 不依赖 Cookie、localStorage 或云端存储来保存秘密；
- 认证失败时不创建明文下载；
- 在输入、密钥或参数改变后清理旧输出，防止用户下载过期结果；
- 明确说明浏览器内存擦除和侧信道能力的限制。

纯前端实现不自动意味着密钥管理安全。恶意扩展、被篡改页面、供应链脚本和已失陷设备仍可能获取秘密。

### 12.4 C#／.NET 实现

推荐公开命名：

```csharp
using MazeFile;

byte[] key = MF2.GenerateKey();
byte[] package = MF2.Encrypt(plaintext, key);
MF2DecryptedFile result = MF2.Decrypt(package, key);
```

实现可以使用 `IncrementalHash`、`Span<T>`、`ArrayPool<T>` 和原地变换减少分配，但这些属于实现细节，不是互操作要求。

## 13. 安全注意事项

### 13.1 Salt 与 Nonce 的作用

Salt 用于 HKDF Extract，使不同封装产生不同的子密钥集合。Nonce 用于 XChaCha20，192 位随机 Nonce 适合随机生成。

二者都不能被 MazeSeed 替代。MazeSeed 仅控制编织路径，不承担标准密码内核的随机化职责。

> **安全要求：MazeWeave 绝不能作为掩盖底层密码学参数重用（如 Nonce 碰撞）的“遮羞布”。更换迷宫路径不会改变已经发生的安全事件。**

### 13.2 Encrypt-then-MAC

MF2 V2 先加密再认证，并在解密前认证。实现者不得改成“先解密、再比较 Tag”，也不得只认证密文而忽略头部。

### 13.3 元数据不是访问控制系统

FileType 和 AppData 经过认证，可以阻止将合法封装误用于不匹配的应用上下文，但它们不是用户身份、权限或授权系统。

### 13.4 反回滚限制

HMAC 能判断文件是否被修改，却不能区分“最新合法文件”和“过去合法文件”。若需要反回滚，应引入可信的外部计数器、服务端状态、安全硬件或其他单调状态机制。

### 13.5 可视化限制

路径图、动画、雪崩效果及可逆过程可用于理解和演示 MazeWeave，但不得被用作安全性证据。可视化不会改变底层安全边界。

## 14. 测试向量

### 14.1 完整 MZW2 封装向量

测试输入：

```text
MasterKey = 000102030405060708090a0b0c0d0e0f
            101112131415161718191a1b1c1d1e1f

Salt      = 000102030405060708090a0b0c0d0e0f

Nonce     = 000102030405060708090a0b0c0d0e0f
            1011121314151617

MazeSeed  = a0a1a2a3a4a5a6a7a8a9aaabacadaeaf

MazeRounds = 6
Plaintext  = UTF-8("Hello, MF2_V2!")
FileType   = ASCII("SAVE")
AppData    = 00000000000000000000000000000000
```

明文长度为 14 字节，输出封装长度为 142 字节。

完整输出 Hex：

```text
4d5a5732000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f1011121314151617a0a1a2a3a4a5a6a7a8a9aaabacadaeaf02000000534156450e00000000000000000000000000000000000000000000000600000049bcf1f80bbc48b9c56dd14dff25eaa8d3d1cd204d08094398c12433671dd71961b67b1da909c46899d55431d578
```

实现应同时验证：

- 正向加密逐字节等于上述输出；
- 解密上述输出得到原始明文；
- 任意一位头部、密文或 Tag 相关数据被改变后均拒绝；
- 使用其他主密钥时认证失败；
- 期望 FileType 或 AppData 不匹配时不返回明文。

### 14.2 独立 MazeWeave 向量

输入为 80 字节：

```text
for i = 0 .. 79:
    Input[i] = (i * 37 + 11) mod 256
```

参数：

```text
MazeKey    = 000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f
MazeSeed   = a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
MazeRounds = 6
```

输出 Hex：

```text
7dc558eb59e33a79aad5160fe9d08322fa8052def20724e2e6766be07b3fedd71d26f9477f4bc3456e2a627d01ff0456c90d869c75f1d516b86c8b5eee4bc29f9eececa03571d394bdee22684616b53e
```

对该输出执行 MazeUnweave 必须恢复原始 80 字节输入。

### 14.3 推荐一致性测试矩阵

兼容实现至少应覆盖：

| 类别 | 建议输入 |
|---|---|
| 空与短输入 | 0、1、2、3、4、5 字节 |
| 分组边界 | 31、32、33、63、64、65 字节 |
| 头部附近 | 95、96、97、127、128、129 字节 |
| Tile 边界 | 223、224、225、255、256、257 字节 |
| 多 Tile | 511、512、513、4096 字节 |
| 轮数 | 2、3、6、11、12 |
| 非法轮数 | 负数、0、1、13、非整数 |
| 非法格式 | 错误 Magic、Version、Flags、Reserved、声明长度 |
| 篡改 | 头部、每个 Tile、Tag、截断、追加、块重排 |
| 密钥 | 错误密钥、短密钥、长密钥、空密钥 |
| 元数据 | FileType／AppData 匹配与不匹配 |
| 随机互操作 | 不同语言实现双向加密与解密 |

## 15. 兼容性与版本策略

### 15.1 V2 内不可变内容

以下内容在 MZW2 V2 内不可改变：

- Magic 和 Version；
- 字段偏移与长度；
- HKDF、HMAC 和 MazeWeave 域分离字符串；
- XChaCha20 Nonce 切分和初始计数器；
- HMAC 覆盖范围；
- MazeWeave 控制带、路径、门、通道及镜像算法；
- 固定测试向量。

任何改变线上字节解释或兼容性的修改，都必须使用新的协议版本，并根据需要更换 Magic、Version 和域分离字符串。

### 15.2 扩展名兼容

旧文件如果本身是合法的 `MZW2` V2 内容，仅因历史原因命名为 `.mzw2`，改名为 `.mf2` 后即可继续使用，无需重新加密。

旧标准 `MZF2` 或其他格式即使改名为 `.mf2`，也不会因此兼容。实现必须依据文件头和认证结果判断，而不是依据后缀判断。

### 15.3 未知版本

遇到未知 Magic 或 Version 时，实现必须拒绝。禁止尝试将未知格式自动解释为 V1、V2 或“最接近版本”。

## 16. 一致性检查清单

实现者在声明兼容 MF2 V2 前，应逐项确认：

- [ ] 主密钥严格为 32 字节，生产密钥来自 CSPRNG；
- [ ] 正常加密使用随机 Salt、Nonce 和 MazeSeed；
- [ ] HKDF Extract 与 Expand 的输入顺序完全正确；
- [ ] XChaCha20 使用 24 字节 Nonce、HChaCha20 和初始计数器 1；
- [ ] HMAC 覆盖完整 96 字节头部和原始密文；
- [ ] Tag 位于原始密文之后，并共同进入 MazeWeave；
- [ ] MazeWeave Tile、Round、Phase 和控制带完全一致；
- [ ] 解密先验证 HMAC，再核对期望元数据，最后计算明文；
- [ ] 认证失败和元数据不匹配均不返回明文；
- [ ] 文件 API 在全部成功前不写目标明文文件；
- [ ] 严格拒绝非法版本、长度、轮数和非零保留字段；
- [ ] 完整封装固定向量逐字节通过；
- [ ] 独立 MazeWeave 固定向量逐字节通过；
- [ ] 至少完成一种其他语言实现的双向随机互操作测试；
- [ ] 未将 MazeWeave、测试向量或雪崩现象宣传为安全证明；
- [ ] 未宣称协议已通过独立第三方审计。

## 17. 参考资料

以下资料用于理解标准组件和规范性术语；MZW2 容器与 MazeWeave 本身以本文档为准：

1. RFC 2119：Key words for use in RFCs to Indicate Requirement Levels；
2. RFC 8174：Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words；
3. RFC 2104：HMAC: Keyed-Hashing for Message Authentication；
4. RFC 5869：HMAC-based Extract-and-Expand Key Derivation Function（HKDF）；
5. RFC 8439：ChaCha20 and Poly1305 for IETF Protocols；
6. FIPS PUB 180-4：Secure Hash Standard（SHS）；
7. HChaCha20 与 XChaCha20 构造的公开设计资料。

## 18. 文档变更记录

### 1.0.2 — 2026-12-04

- 移除全部 Emoji，统一采用正式的规范文档表述；
- 保留关键词加粗、安全要求引用块、目录及伪代码注释；
- 仅调整文档风格，不改变协议内容。

### 1.0.1 — 2026-12-04

- 增加可点击目录与 MazeWeave 核心流水线说明；
- 统一高亮规范性关键词和关键安全红线；
- 为 Feistel 门、动态路径、通道移位和镜像折叠伪代码增加编号注释；
- 强化 Nonce 重用与 MazeSeed 误用的安全警示；
- 仅调整文档表达与排版，不改变任何协议字节、算法或测试向量。

### 1.0.0 — 2026-12-04

- 首次形成完整、独立的 MF2 V2 协议规范；
- 明确免责声明、安全边界与非目标；
- 固定 MZW2 头部、密钥派生、认证和 MazeWeave 细节；
- 补充严格解密顺序、文件写入要求及错误分类；
- 收录完整 142 字节封装向量与独立 MazeWeave 向量；
- 明确 `.mf2`、旧 `.mzw2` 和未知版本的兼容规则。

---

**文档结束。**
