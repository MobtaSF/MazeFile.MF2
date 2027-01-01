# MazeFile.MF2 2.0.2

MF2 的独立托管 C# 内核，当前实现 V2 容器。内部容器标识为 **MZW2**，对外文件扩展名为 **`.mf2`**。

## 项目与文档

- [GitHub 主仓库：源码、Issue 与 Releases](https://github.com/MobtaSF/MazeFile.MF2)
- [Clarlan 项目主页](https://www.clarlan.com/mf2/)
- [MF2 V2 中英文协议规范](https://www.clarlan.com/mf2/spec)
- [浏览器在线试用](https://www.clarlan.com/mf2/)

GitHub 是源码与问题反馈的主入口；Clarlan 提供规范、项目介绍和在线试用，不作为 NuGet 包源。

## 命名约定

- 正式 C# 入口统一为 **`MF2`**，例如 `MF2.Encrypt()`、`MF2.Decrypt()`。
- 配置和结果类型使用 `MF2Options`、`MF2DecryptionOptions`、`MF2DecryptedFile`。
- **V2 只表示当前实现版本**，不进入公开类名；协议内部的 `MF2_V2` 域分离字符串为兼容既有文件而保留。
- 命名空间为 `MazeFile`，引用后写 `using MazeFile;`。

- 目标框架：`.NET 8`、`.NET Standard 2.1`
- 无原生依赖、无网络请求、无第三方 NuGet 依赖
- XChaCha20＋HKDF-SHA-256＋HMAC-SHA-256（Encrypt-then-MAC）
- 原创 MazeWeave 可逆编织层，支持 2–12 轮
- 字节数组、文本、Stream、文件、异步、元数据和路径预览 API
- 无全局状态的外部密钥派生接口，Argon2id 实现由独立扩展包提供

## 引用

### NuGet 包

从 NuGet.org 安装：

```bash
dotnet add package MazeFile.MF2 --version 2.0.2
```

需要密码派生时，另装官方扩展；核心包仍不携带 Argon2 依赖：

```bash
dotnet add package MazeFile.MF2.Argon2id --version 1.0.0
```

如果使用从 GitHub Release 下载的 `.nupkg`，请将其放入本地包源目录，然后安装：

```bash
dotnet add package MazeFile.MF2 --version 2.0.2 --source /你的本地包目录
```

也可以在项目中直接添加：

```xml
<PackageReference Include="MazeFile.MF2" Version="2.0.2" />
```

### 直接引用 DLL

`.NET 8` 项目引用 `net8.0/MazeFile.MF2.dll`；兼容 `.NET Standard 2.1` 的项目引用 `netstandard2.1/MazeFile.MF2.dll`。同目录 XML 文件用于 IDE 智能提示。

```xml
<ItemGroup>
  <Reference Include="MazeFile.MF2">
    <HintPath>net8.0/MazeFile.MF2.dll</HintPath>
  </Reference>
</ItemGroup>
```

Unity 等运行时请使用其兼容的目标框架 DLL；本包未在 Unity 编辑器中实测。

## 最快开始

```csharp
using MazeFile;

byte[] key = MF2.GenerateKey(); // 32 字节高熵密钥，请另行安全备份

byte[] package = MF2.EncryptText("你好，MF2！", key);
string text = MF2.DecryptText(package, key);
```

`package` 可以直接保存为 `.mf2` 文件。内部文件头仍是 `MZW2`，修改扩展名不会改变容器内容。

## 可选密码派生

安装 `MazeFile.MF2.Argon2id` 后，可以通过显式 Provider 派生密钥，不使用全局注册：

```csharp
using System.Text;
using MazeFile;

var provider = new MF2Argon2idProvider();
var options = new MF2Argon2idOptions();
byte[] password = Encoding.UTF8.GetBytes("高强度长密码");
byte[] kdfSalt = MF2Argon2idProvider.GenerateSalt();
byte[] plaintext = Encoding.UTF8.GetBytes("MF2 password example");

byte[] key = MF2.DeriveKey(provider, password, kdfSalt, options);
byte[] package = MF2.Encrypt(plaintext, key);
```

必须保存算法标识、KDF Salt 和参数，以便解密时重新派生。KDF Salt 与 MZW2 内部 HKDF Salt 不同，不能混用。扩展包另提供限并发异步服务；主包不缓存密码、Provider 或派生密钥。

## 字节数组与元数据

```csharp
byte[] plaintext = File.ReadAllBytes("save.dat");
byte[] package = MF2.Encrypt(plaintext, key);

using MF2DecryptedFile restored = MF2.Decrypt(package, key);
byte[] output = restored.Plaintext;
int rounds = restored.MazeRounds;
byte[] fileType = restored.FileType;
byte[] appData = restored.AppData;
```

只需要明文时：

```csharp
byte[] output = MF2.DecryptBytes(package, key);
```

不希望用异常处理格式、认证或元数据失败时：

```csharp
if (!MF2.TryDecrypt(package, key, out MF2DecryptedFile? result))
{
    // 格式错误、密钥错误、篡改或期望元数据不匹配；没有候选明文返回。
}
else
{
    using (result)
    {
        // 使用 result.Plaintext
    }
}
```

## 文件 API

```csharp
// 默认生成 save.dat.mf2
string packedPath = MF2.EncryptFile("save.dat", key);

// 显式指定输出，避免覆盖原文件
string restoredPath = MF2.DecryptFile(
    packedPath,
    key,
    outputPath: "recovered.dat");
```

`DecryptFile` 未指定 `outputPath` 时会移除末尾 `.mf2`；没有该后缀则追加 `.decrypted`。输出在认证和解密全部完成后才写入。

## Stream 与异步 API

```csharp
using var input = File.OpenRead("save.dat");
using var output = File.Create("save.dat.mf2");
MF2.Encrypt(input, output, key);
```

```csharp
byte[] package = await MF2.EncryptAsync(plaintext, key);
using MF2DecryptedFile restored = await MF2.DecryptAsync(package, key);
string packedPath = await MF2.EncryptFileAsync("save.dat", key);
string restoredPath = await MF2.DecryptFileAsync(packedPath, key, "recovered.dat");
```

异步方法将计算放到线程池，适合避免阻塞游戏或桌面应用 UI 线程。取消令牌主要取消尚未开始的任务；计算启动后不会在每个内部轮次中轮询取消。

## 加密参数与固定测试向量

```csharp
var options = new MF2Options
{
    MazeRounds = 6,
    FileType = new byte[] { 0x53, 0x41, 0x56, 0x45 }, // SAVE
    AppData = new byte[16]
};

byte[] package = MF2.Encrypt(plaintext, key, options);
```

默认每次安全随机生成 Salt、Nonce 和 Maze Seed。也可以显式设置：

```csharp
options.Salt = new byte[16];
options.Nonce = new byte[24];
options.MazeSeed = new byte[16];
```

**固定 Salt 与 Nonce 只用于测试复现。同一主密钥下重复它们会重用标准内核密钥流；更换 Maze Seed 不能修复这个问题。**

解密时可附加认证后的元数据约束：

```csharp
var expected = new MF2DecryptionOptions
{
    ExpectedFileType = new byte[] { 0x53, 0x41, 0x56, 0x45 },
    ExpectedAppData = new byte[16]
};

using var restored = MF2.Decrypt(package, key, expected);
```

## 独立 MazeWeave 与路径预览

```csharp
byte[] woven = MF2.MazeWeave(input, mazeKey, mazeSeed, rounds: 6);
byte[] original = MF2.MazeUnweave(woven, mazeKey, mazeSeed, rounds: 6);

int[] path = MF2.PreviewMazePath(
    key,
    salt,
    mazeSeed,
    length: 64,
    round: 0); // 第 1 轮
```

这些高级接口使用独立的 32 字节迷宫子密钥；它们不会替代标准内核加密和认证。

## 2.0.2 密钥派生扩展接口

- 新增 `IMF2KeyDerivationProvider` 和通用 `MF2KeyDerivationOptions` 基类。
- 新增 `MF2.DeriveKey(provider, password, salt, options)`，显式传入实现并检查 32 字节结果。
- 不使用全局 Provider 注册，不给核心包增加第三方依赖。
- 非法长度结果在抛出异常前清零。
- MZW2 容器、既有加解密 API 和固定测试向量完全不变。
- 官方 `MazeFile.MF2.Argon2id 1.0.0` 扩展单独发布。

## 2.0.1 实现优化

公开 `MF2.*` API、MZW2 容器格式和固定向量均保持不变。

- HMAC 改用 `IncrementalHash` 分段送入 Domain、Header 和 Ciphertext，不再拼接完整认证输入。
- ChaCha20 使用 `Span` 和固定大小的栈上工作区，不再为每个 64 字节块分配状态数组和输出数组。
- MazeWeave 对输出包体进行原地 tile 变换，并复用固定大小的路径、控制带和通道工作区。
- 加密直接生成最终封装，不再依次创建完整 `ciphertext`、`innerBody`、`wovenBody` 和 `package` 副本。
- 解密共享包体缓冲区，`DecryptBytes()` 通过所有权转移返回明文，不再额外克隆完整明文。
- 可定位 Stream 直接读入最终数组；不可定位 Stream 使用池化读取缓冲区。

本机 .NET 8、1 MiB 输入、6 轮、5 次迭代的参考测量：

| 操作 | 2.0.0 单次托管分配 | 2.0.1 单次托管分配 | 分配量下降 |
| --- | ---: | ---: | ---: |
| 加密 | 约 210.68 MiB | 约 1.00 MiB | 约 99.52% |
| `DecryptBytes` 解密 | 约 211.68 MiB | 约 2.00 MiB | 约 99.05% |

同次本地参考耗时约下降 30%。这些数字不是 Unity 或其他设备上的性能承诺；大文件仍应预留完整输入、输出及必要工作缓冲区的内存。

## 安全说明

- 输入应是 32 字节高熵密钥，不是口令；口令场景需要专用口令 KDF。
- HMAC 和期望元数据全部通过后才执行 XChaCha20 解密。
- 即使完全逆转 MazeWeave，得到的仍只是标准内核密文和 Tag。
- 固定测试向量、往返和篡改测试验证实现一致性，不构成第三方安全审计。
- 本库未获得第三方密码学审计，也不承诺单机端能彻底防止密钥提取、逻辑补丁、明文转储或完整旧文件回滚。

## 大文件与内存

当前 `Stream` 和文件 API 会先将完整输入读入内存，再进行整体认证和变换；它们不是常量内存的分块流式格式。完整输入、最终封装或解密临时包体仍会同时占用内存，超大文件请预留相应空间。这样设计是为了保持与现有 MF2 V2／MZW2 容器逐字节兼容。
