using System;

namespace MazeFile
{
    /// <summary>认证并解密后的明文和元数据。Dispose 会清零本对象持有的数组。</summary>
    public sealed class MF2DecryptedFile : IDisposable
    {
        internal MF2DecryptedFile(
            byte[] plaintext, byte[] salt, byte[] nonce, byte[] mazeSeed,
            int mazeRounds, byte[] fileType, byte[] appData)
        {
            Plaintext = plaintext;
            Salt = salt;
            Nonce = nonce;
            MazeSeed = mazeSeed;
            MazeRounds = mazeRounds;
            FileType = fileType;
            AppData = appData;
        }

        /// <summary>已通过认证并完成 XChaCha20 解密的明文。</summary>
        public byte[] Plaintext { get; private set; }
        /// <summary>封装中的 16 字节 Salt。</summary>
        public byte[] Salt { get; private set; }
        /// <summary>封装中的 24 字节 Nonce。</summary>
        public byte[] Nonce { get; private set; }
        /// <summary>封装中的 16 字节 Maze Seed。</summary>
        public byte[] MazeSeed { get; private set; }
        /// <summary>从封装头恢复的 MazeWeave 轮数。</summary>
        public int MazeRounds { get; private set; }
        /// <summary>4 字节文件类型。</summary>
        public byte[] FileType { get; private set; }
        /// <summary>16 字节应用数据。</summary>
        public byte[] AppData { get; private set; }
        /// <summary>容器版本，当前固定为 2。</summary>
        public int Version => 2;
        /// <summary>明文字节长度。</summary>
        public int PlaintextLength => Plaintext.Length;

        internal byte[] DetachPlaintext()
        {
            byte[] plaintext = Plaintext;
            Plaintext = Array.Empty<byte>();
            return plaintext;
        }

        /// <summary>清零明文及本对象持有的元数据数组。</summary>
        public void Dispose()
        {
            Clear(Plaintext); Clear(Salt); Clear(Nonce); Clear(MazeSeed); Clear(FileType); Clear(AppData);
            Plaintext = Array.Empty<byte>(); Salt = Array.Empty<byte>(); Nonce = Array.Empty<byte>();
            MazeSeed = Array.Empty<byte>(); FileType = Array.Empty<byte>(); AppData = Array.Empty<byte>();
        }

        private static void Clear(byte[] value)
        {
            if (value.Length != 0) Array.Clear(value, 0, value.Length);
        }
    }
}
