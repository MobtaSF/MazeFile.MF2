namespace MazeFile
{
    /// <summary>MF2 加密参数。Salt、Nonce、MazeSeed 留空时分别安全随机生成。</summary>
    public sealed class MF2Options
    {
        /// <summary>MazeWeave 轮数，范围 2–12，默认 6。</summary>
        public int MazeRounds { get; set; } = MF2.DefaultMazeRounds;

        /// <summary>16 字节 Salt；仅测试复现时应显式指定。</summary>
        public byte[]? Salt { get; set; }

        /// <summary>24 字节 Nonce；仅测试复现时应显式指定。</summary>
        public byte[]? Nonce { get; set; }

        /// <summary>16 字节 Maze Seed；仅测试复现时应显式指定。</summary>
        public byte[]? MazeSeed { get; set; }

        /// <summary>4 字节文件类型，默认 ASCII “SAVE”。</summary>
        public byte[] FileType { get; set; } = new byte[] { 0x53, 0x41, 0x56, 0x45 };

        /// <summary>16 字节应用数据，默认全零并进入 HMAC 认证。</summary>
        public byte[] AppData { get; set; } = new byte[MF2.AppDataSize];
    }

    /// <summary>MF2 解密约束。期望值为 null 表示不限制。</summary>
    public sealed class MF2DecryptionOptions
    {
        /// <summary>可选的 4 字节期望文件类型；HMAC 通过后才进行比较。</summary>
        public byte[]? ExpectedFileType { get; set; }

        /// <summary>可选的 16 字节期望应用数据；HMAC 通过后才进行比较。</summary>
        public byte[]? ExpectedAppData { get; set; }
    }
}
