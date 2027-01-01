using System;

namespace MazeFile
{
    /// <summary>
    /// 密钥派生参数的通用基类。具体算法在自己的扩展包中定义不可变参数类型。
    /// </summary>
    public abstract class MF2KeyDerivationOptions
    {
    }

    /// <summary>
    /// 外部密钥派生实现。实现必须为每次调用创建独立计算状态，不得缓存密码或派生密钥。
    /// </summary>
    public interface IMF2KeyDerivationProvider
    {
        /// <summary>稳定的小写算法标识，例如 argon2id。</summary>
        string AlgorithmId { get; }

        /// <summary>根据密码、算法专用 Salt 和参数派生新的 32 字节密钥。</summary>
        byte[] DeriveKey(byte[] password, byte[] salt, MF2KeyDerivationOptions options);
    }

    public static partial class MF2
    {
        /// <summary>
        /// 通过显式提供的外部实现派生 32 字节密钥。主包不注册全局实现，也不包含具体密码 KDF。
        /// 调用方必须保存算法标识、KDF Salt 和参数，以便解密时重新派生同一密钥。
        /// </summary>
        public static byte[] DeriveKey(
            IMF2KeyDerivationProvider provider,
            byte[] password,
            byte[] salt,
            MF2KeyDerivationOptions options)
        {
            if (provider == null) throw new ArgumentNullException(nameof(provider));
            if (password == null) throw new ArgumentNullException(nameof(password));
            if (salt == null) throw new ArgumentNullException(nameof(salt));
            if (options == null) throw new ArgumentNullException(nameof(options));

            byte[] key = provider.DeriveKey(password, salt, options);
            if (key == null)
                throw new InvalidOperationException("密钥派生实现必须返回新的 32 字节密钥");
            if (key.Length != KeySize)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
                throw new InvalidOperationException("密钥派生实现必须返回新的 32 字节密钥");
            }
            return key;
        }
    }
}
