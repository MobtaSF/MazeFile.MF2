using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace MazeFile
{
    /// <summary>
    /// MF2 本地加密内核，当前实现 V2 容器。内部容器标识为 MZW2，对外文件扩展名为 .mf2。
    /// 所有 API 均在当前进程内完成，不发起网络请求。
    /// </summary>
    public static partial class MF2
    {
        /// <summary>主密钥长度：32 字节。</summary>
        public const int KeySize = 32;
        /// <summary>Salt 长度：16 字节。</summary>
        public const int SaltSize = 16;
        /// <summary>XChaCha20 Nonce 长度：24 字节。</summary>
        public const int NonceSize = 24;
        /// <summary>Maze Seed 长度：16 字节。</summary>
        public const int MazeSeedSize = 16;
        /// <summary>文件类型字段长度：4 字节。</summary>
        public const int FileTypeSize = 4;
        /// <summary>应用数据字段长度：16 字节。</summary>
        public const int AppDataSize = 16;
        /// <summary>HMAC-SHA-256 Tag 长度：32 字节。</summary>
        public const int TagSize = 32;
        /// <summary>MZW2 固定头长度：96 字节。</summary>
        public const int HeaderSize = 96;
        /// <summary>封装相对明文的固定额外开销：128 字节。</summary>
        public const int Overhead = HeaderSize + TagSize;
        /// <summary>MazeWeave 独立编织单元：256 字节。</summary>
        public const int MazeTileSize = 256;
        /// <summary>MazeWeave 最少轮数：2。</summary>
        public const int MinMazeRounds = 2;
        /// <summary>MazeWeave 最多轮数：12。</summary>
        public const int MaxMazeRounds = 12;
        /// <summary>MazeWeave 默认轮数：6。</summary>
        public const int DefaultMazeRounds = 6;
        /// <summary>对外文件扩展名：.mf2。</summary>
        public const string FileExtension = ".mf2";
        /// <summary>内部容器标识：MZW2。</summary>
        public const string ContainerMagic = "MZW2";

        /// <summary>生成 32 字节高熵主密钥。调用方负责安全备份和销毁。</summary>
        public static byte[] GenerateKey() => MF2Cryptography.RandomBytes(KeySize);

        /// <summary>加密字节数组并返回完整 MF2 封装，长度增加 128 字节。</summary>
        public static byte[] Encrypt(byte[] plaintext, byte[] key, MF2Options? options = null)
        {
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            MF2Cryptography.ValidateBytes(key, KeySize, nameof(key));
            EncryptionSnapshot snapshot = EncryptionSnapshot.Create(options);
            return EncryptPackage(plaintext, key, snapshot);
        }

        /// <summary>验证完整封装和可选元数据约束，认证通过后才返回明文。</summary>
        public static MF2DecryptedFile Decrypt(byte[] package, byte[] key, MF2DecryptionOptions? options = null)
        {
            if (package == null) throw new ArgumentNullException(nameof(package));
            MF2Cryptography.ValidateBytes(key, KeySize, nameof(key));
            DecryptionSnapshot expected = DecryptionSnapshot.Create(options);
            return DecryptPackage(package, key, expected);
        }

        /// <summary>认证并解密，只返回明文字节；元数据对象会被清零。</summary>
        public static byte[] DecryptBytes(byte[] package, byte[] key, MF2DecryptionOptions? options = null)
        {
            using (MF2DecryptedFile result = Decrypt(package, key, options))
                return result.DetachPlaintext();
        }

        /// <summary>
        /// 尝试认证并解密。格式、认证或期望元数据失败时返回 false；
        /// 空引用、密钥长度或期望参数长度错误仍会抛出异常。
        /// </summary>
        public static bool TryDecrypt(
            byte[] package, byte[] key, out MF2DecryptedFile? result, MF2DecryptionOptions? options = null)
        {
            try { result = Decrypt(package, key, options); return true; }
            catch (MF2FormatException) { result = null; return false; }
            catch (MF2AuthenticationException) { result = null; return false; }
            catch (MF2MetadataException) { result = null; return false; }
        }

        /// <summary>按 UTF-8 编码文本并加密。</summary>
        public static byte[] EncryptText(string text, byte[] key, MF2Options? options = null)
        {
            if (text == null) throw new ArgumentNullException(nameof(text));
            return Encrypt(new UTF8Encoding(false).GetBytes(text), key, options);
        }

        /// <summary>认证并解密后按严格 UTF-8 解码文本。</summary>
        public static string DecryptText(byte[] package, byte[] key, MF2DecryptionOptions? options = null)
        {
            using (MF2DecryptedFile result = Decrypt(package, key, options))
                return new UTF8Encoding(false, true).GetString(result.Plaintext);
        }

        /// <summary>从 Stream 读取全部明文，加密后写入目标 Stream。</summary>
        public static void Encrypt(Stream plaintext, Stream destination, byte[] key, MF2Options? options = null)
        {
            if (plaintext == null) throw new ArgumentNullException(nameof(plaintext));
            if (destination == null) throw new ArgumentNullException(nameof(destination));
            if (!plaintext.CanRead) throw new ArgumentException("输入 Stream 不可读", nameof(plaintext));
            if (!destination.CanWrite) throw new ArgumentException("目标 Stream 不可写", nameof(destination));
            byte[] input = ReadAllBytes(plaintext);
            byte[] package = Encrypt(input, key, options);
            destination.Write(package, 0, package.Length);
        }

        /// <summary>从 Stream 读取完整封装，认证并返回明文与元数据。</summary>
        public static MF2DecryptedFile Decrypt(Stream package, byte[] key, MF2DecryptionOptions? options = null)
        {
            if (package == null) throw new ArgumentNullException(nameof(package));
            if (!package.CanRead) throw new ArgumentException("输入 Stream 不可读", nameof(package));
            return Decrypt(ReadAllBytes(package), key, options);
        }

        /// <summary>
        /// 加密文件。outputPath 为空时在输入路径后追加 .mf2；返回输出文件的完整路径。
        /// 加密全部完成后才写入目标文件。
        /// </summary>
        public static string EncryptFile(string inputPath, byte[] key, string? outputPath = null, MF2Options? options = null)
        {
            ValidateFilePath(inputPath, nameof(inputPath));
            outputPath ??= inputPath + FileExtension;
            ValidateFilePath(outputPath, nameof(outputPath));
            byte[] plaintext = File.ReadAllBytes(inputPath);
            byte[] package = Encrypt(plaintext, key, options);
            File.WriteAllBytes(outputPath, package);
            return Path.GetFullPath(outputPath);
        }

        /// <summary>
        /// 验证并解密文件。outputPath 为空时移除末尾 .mf2（不区分大小写），
        /// 没有该后缀则追加 .decrypted；认证和解密全部完成后才写入目标文件。
        /// </summary>
        public static string DecryptFile(
            string inputPath, byte[] key, string? outputPath = null, MF2DecryptionOptions? options = null)
        {
            ValidateFilePath(inputPath, nameof(inputPath));
            outputPath ??= GetDefaultDecryptedPath(inputPath);
            ValidateFilePath(outputPath, nameof(outputPath));
            byte[] package = File.ReadAllBytes(inputPath);
            using (MF2DecryptedFile result = Decrypt(package, key, options))
                File.WriteAllBytes(outputPath, result.Plaintext);
            return Path.GetFullPath(outputPath);
        }

        /// <summary>在线程池上执行字节数组加密，避免阻塞调用方 UI 线程。</summary>
        public static Task<byte[]> EncryptAsync(
            byte[] plaintext, byte[] key, MF2Options? options = null, CancellationToken cancellationToken = default)
            => Task.Run(() => Encrypt(plaintext, key, options), cancellationToken);

        /// <summary>在线程池上执行认证与解密。</summary>
        public static Task<MF2DecryptedFile> DecryptAsync(
            byte[] package, byte[] key, MF2DecryptionOptions? options = null, CancellationToken cancellationToken = default)
            => Task.Run(() => Decrypt(package, key, options), cancellationToken);

        /// <summary>在线程池上执行文件加密。</summary>
        public static Task<string> EncryptFileAsync(
            string inputPath, byte[] key, string? outputPath = null,
            MF2Options? options = null, CancellationToken cancellationToken = default)
            => Task.Run(() => EncryptFile(inputPath, key, outputPath, options), cancellationToken);

        /// <summary>在线程池上执行文件认证与解密。</summary>
        public static Task<string> DecryptFileAsync(
            string inputPath, byte[] key, string? outputPath = null,
            MF2DecryptionOptions? options = null, CancellationToken cancellationToken = default)
            => Task.Run(() => DecryptFile(inputPath, key, outputPath, options), cancellationToken);

        /// <summary>高级接口：直接使用 32 字节迷宫子密钥执行正向 MazeWeave。</summary>
        public static byte[] MazeWeave(byte[] input, byte[] mazeKey, byte[] mazeSeed, int rounds = DefaultMazeRounds)
        {
            if (input == null) throw new ArgumentNullException(nameof(input));
            byte[] output = new byte[input.Length];
            MF2MazeWeave.Transform(input, output, mazeKey, mazeSeed, rounds, false);
            return output;
        }

        /// <summary>高级接口：逆转 MazeWeave，恢复输入字节。</summary>
        public static byte[] MazeUnweave(byte[] input, byte[] mazeKey, byte[] mazeSeed, int rounds = DefaultMazeRounds)
        {
            if (input == null) throw new ArgumentNullException(nameof(input));
            byte[] output = new byte[input.Length];
            MF2MazeWeave.Transform(input, output, mazeKey, mazeSeed, rounds, true);
            return output;
        }

        /// <summary>高级接口：生成与浏览器版一致的路径预览排列，round 从 0 开始。</summary>
        public static int[] PreviewMazePath(
            byte[] key, byte[] salt, byte[] mazeSeed, int length = 64, int round = 0)
            => MF2MazeWeave.PreviewPath(key, salt, mazeSeed, length, round);

        private static byte[] ReadAllBytes(Stream input)
        {
            if (input.CanSeek)
            {
                long remaining = input.Length - input.Position;
                if (remaining < 0 || remaining > int.MaxValue) throw new MF2Exception("输入 Stream 超出当前 API 的长度上限");
                byte[] output = new byte[(int)remaining];
                int offset = 0;
                while (offset < output.Length)
                {
                    int read = input.Read(output, offset, output.Length - offset);
                    if (read == 0) throw new EndOfStreamException("读取 Stream 时提前到达末尾");
                    offset += read;
                }
                return output;
            }

            using (MemoryStream memory = new MemoryStream())
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(81920);
                try
                {
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) != 0)
                        memory.Write(buffer, 0, read);
                    return memory.ToArray();
                }
                finally { ArrayPool<byte>.Shared.Return(buffer); }
            }
        }

        private static void ValidateFilePath(string value, string name)
        {
            if (value == null) throw new ArgumentNullException(name);
            if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("文件路径不能为空", name);
        }

        private static string GetDefaultDecryptedPath(string inputPath)
        {
            string? directory = Path.GetDirectoryName(inputPath);
            string name = Path.GetFileName(inputPath);
            string outputName;
            if (name.EndsWith(FileExtension, StringComparison.OrdinalIgnoreCase))
                outputName = name.Substring(0, name.Length - FileExtension.Length);
            else
                outputName = name + ".decrypted";
            if (outputName.Length == 0) outputName = "decrypted.bin";
            return string.IsNullOrEmpty(directory) ? outputName : Path.Combine(directory, outputName);
        }

        private sealed class EncryptionSnapshot
        {
            internal byte[] Salt = Array.Empty<byte>();
            internal byte[] Nonce = Array.Empty<byte>();
            internal byte[] MazeSeed = Array.Empty<byte>();
            internal byte[] FileType = Array.Empty<byte>();
            internal byte[] AppData = Array.Empty<byte>();
            internal int MazeRounds;

            internal static EncryptionSnapshot Create(MF2Options? options)
            {
                MF2Options source = options ?? new MF2Options();
                EncryptionSnapshot snapshot = new EncryptionSnapshot
                {
                    Salt = source.Salt == null ? MF2Cryptography.RandomBytes(SaltSize) : (byte[])source.Salt.Clone(),
                    Nonce = source.Nonce == null ? MF2Cryptography.RandomBytes(NonceSize) : (byte[])source.Nonce.Clone(),
                    MazeSeed = source.MazeSeed == null ? MF2Cryptography.RandomBytes(MazeSeedSize) : (byte[])source.MazeSeed.Clone(),
                    FileType = source.FileType == null
                        ? throw new ArgumentNullException(nameof(MF2Options.FileType)) : (byte[])source.FileType.Clone(),
                    AppData = source.AppData == null
                        ? throw new ArgumentNullException(nameof(MF2Options.AppData)) : (byte[])source.AppData.Clone(),
                    MazeRounds = source.MazeRounds
                };
                MF2Cryptography.ValidateBytes(snapshot.Salt, SaltSize, nameof(MF2Options.Salt));
                MF2Cryptography.ValidateBytes(snapshot.Nonce, NonceSize, nameof(MF2Options.Nonce));
                MF2Cryptography.ValidateBytes(snapshot.MazeSeed, MazeSeedSize, nameof(MF2Options.MazeSeed));
                MF2Cryptography.ValidateBytes(snapshot.FileType, FileTypeSize, nameof(MF2Options.FileType));
                MF2Cryptography.ValidateBytes(snapshot.AppData, AppDataSize, nameof(MF2Options.AppData));
                MF2MazeWeave.ValidateRounds(snapshot.MazeRounds);
                return snapshot;
            }
        }

        private sealed class DecryptionSnapshot
        {
            internal byte[]? ExpectedFileType;
            internal byte[]? ExpectedAppData;

            internal static DecryptionSnapshot Create(MF2DecryptionOptions? options)
            {
                DecryptionSnapshot snapshot = new DecryptionSnapshot();
                if (options == null) return snapshot;
                snapshot.ExpectedFileType = options.ExpectedFileType == null ? null : (byte[])options.ExpectedFileType.Clone();
                snapshot.ExpectedAppData = options.ExpectedAppData == null ? null : (byte[])options.ExpectedAppData.Clone();
                if (snapshot.ExpectedFileType != null)
                    MF2Cryptography.ValidateBytes(snapshot.ExpectedFileType, FileTypeSize, nameof(MF2DecryptionOptions.ExpectedFileType));
                if (snapshot.ExpectedAppData != null)
                    MF2Cryptography.ValidateBytes(snapshot.ExpectedAppData, AppDataSize, nameof(MF2DecryptionOptions.ExpectedAppData));
                return snapshot;
            }
        }

        private static byte[] EncryptPackage(byte[] plaintext, byte[] key, EncryptionSnapshot snapshot)
        {
            if ((long)plaintext.Length + Overhead > int.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(plaintext), "明文超出当前封装的长度上限");

            // 只分配最终封装一次：密文和 Tag 直接写入包体，然后对包体原地编织。
            byte[] package = new byte[HeaderSize + plaintext.Length + TagSize];
            Span<byte> header = package.AsSpan(0, HeaderSize);
            MF2Cryptography.Magic.AsSpan().CopyTo(header);
            snapshot.Salt.AsSpan().CopyTo(header.Slice(4));
            snapshot.Nonce.AsSpan().CopyTo(header.Slice(20));
            snapshot.MazeSeed.AsSpan().CopyTo(header.Slice(44));
            MF2Cryptography.Version2.AsSpan().CopyTo(header.Slice(60));
            snapshot.FileType.AsSpan().CopyTo(header.Slice(64));
            BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(68, 8), (ulong)plaintext.Length);
            snapshot.AppData.AsSpan().CopyTo(header.Slice(76));
            header[92] = (byte)snapshot.MazeRounds;

            using (MF2Cryptography.KeySet keys = MF2Cryptography.DeriveKeys(key, snapshot.Salt))
            {
                byte[]? tag = null;
                try
                {
                    Span<byte> body = package.AsSpan(HeaderSize);
                    Span<byte> ciphertext = body.Slice(0, plaintext.Length);
                    MF2Cryptography.XChaCha20Xor(keys.EncryptionKey, snapshot.Nonce, plaintext, ciphertext, 1);
                    tag = ComputeAuthenticationTag(keys.AuthenticationKey, header, ciphertext);
                    tag.AsSpan().CopyTo(body.Slice(plaintext.Length));
                    MF2MazeWeave.Transform(body, body, keys.MazeKey, snapshot.MazeSeed, snapshot.MazeRounds, false);
                    return package;
                }
                finally { MF2Cryptography.Clear(tag); }
            }
        }

        private static MF2DecryptedFile DecryptPackage(byte[] package, byte[] key, DecryptionSnapshot expected)
        {
            if (package.Length < Overhead || !HasPrefix(package, MF2Cryptography.Magic))
                throw new MF2FormatException("不是有效的 MZW2 文件，或文件已被截断");

            byte[] version = MF2Cryptography.Slice(package, 60, 4);
            if (!MF2Cryptography.FixedTimeEquals(version, MF2Cryptography.Version2))
                throw new MF2FormatException("不支持的 MF2 文件版本");
            ulong declaredLength = BinaryPrimitives.ReadUInt64LittleEndian(package.AsSpan(68, 8));
            if (declaredLength != (ulong)(package.Length - Overhead))
                throw new MF2FormatException("文件声明长度与编织负载长度不一致");
            int mazeRounds = package[92];
            if (mazeRounds < MinMazeRounds || mazeRounds > MaxMazeRounds)
                throw new MF2FormatException("文件中的 MazeWeave 轮数无效");
            if (package[93] != 0 || package[94] != 0 || package[95] != 0)
                throw new MF2FormatException("MF2 保留标志必须为零");

            byte[] salt = MF2Cryptography.Slice(package, 4, SaltSize);
            byte[] nonce = MF2Cryptography.Slice(package, 20, NonceSize);
            byte[] mazeSeed = MF2Cryptography.Slice(package, 44, MazeSeedSize);
            byte[] fileType = MF2Cryptography.Slice(package, 64, FileTypeSize);
            byte[] appData = MF2Cryptography.Slice(package, 76, AppDataSize);
            ReadOnlySpan<byte> header = package.AsSpan(0, HeaderSize);
            byte[] innerBody = new byte[package.Length - HeaderSize];

            using (MF2Cryptography.KeySet keys = MF2Cryptography.DeriveKeys(key, salt))
            {
                byte[]? actualTag = null;
                try
                {
                    MF2MazeWeave.Transform(package.AsSpan(HeaderSize), innerBody, keys.MazeKey, mazeSeed, mazeRounds, true);
                    int ciphertextLength = innerBody.Length - TagSize;
                    Span<byte> ciphertext = innerBody.AsSpan(0, ciphertextLength);
                    actualTag = ComputeAuthenticationTag(keys.AuthenticationKey, header, ciphertext);
                    if (!MF2Cryptography.FixedTimeEquals(actualTag, innerBody.AsSpan(ciphertextLength)))
                        throw new MF2AuthenticationException("认证失败：密钥错误，或文件内容、路径、顺序、长度曾被改动");
                    if (expected.ExpectedFileType != null && !MF2Cryptography.FixedTimeEquals(fileType, expected.ExpectedFileType))
                        throw new MF2MetadataException("认证通过，但文件类型不符合要求");
                    if (expected.ExpectedAppData != null && !MF2Cryptography.FixedTimeEquals(appData, expected.ExpectedAppData))
                        throw new MF2MetadataException("认证通过，但应用数据不符合要求");

                    // 认证和元数据检查全部通过后，才分配并计算候选明文。
                    byte[] plaintext = new byte[ciphertextLength];
                    MF2Cryptography.XChaCha20Xor(keys.EncryptionKey, nonce, ciphertext, plaintext, 1);
                    return new MF2DecryptedFile(plaintext, salt, nonce, mazeSeed, mazeRounds, fileType, appData);
                }
                finally { MF2Cryptography.Clear(innerBody); MF2Cryptography.Clear(actualTag); }
            }
        }

        private static byte[] ComputeAuthenticationTag(
            byte[] authenticationKey, ReadOnlySpan<byte> header, ReadOnlySpan<byte> ciphertext)
        {
            using (System.Security.Cryptography.IncrementalHash hmac =
                System.Security.Cryptography.IncrementalHash.CreateHMAC(
                    System.Security.Cryptography.HashAlgorithmName.SHA256, authenticationKey))
            {
                hmac.AppendData(MF2Cryptography.AuthenticationDomain);
                hmac.AppendData(header);
                hmac.AppendData(ciphertext);
                return hmac.GetHashAndReset();
            }
        }

        private static bool HasPrefix(byte[] source, byte[] prefix)
        {
            if (source.Length < prefix.Length) return false;
            int difference = 0;
            for (int i = 0; i < prefix.Length; i++) difference |= source[i] ^ prefix[i];
            return difference == 0;
        }
    }
}
