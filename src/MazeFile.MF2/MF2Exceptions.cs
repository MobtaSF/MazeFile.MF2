using System;

namespace MazeFile
{
    /// <summary>MF2 基础异常。</summary>
    public class MF2Exception : Exception
    {
        /// <summary>使用错误说明创建异常。</summary>
        public MF2Exception(string message) : base(message) { }
        /// <summary>使用错误说明和内部异常创建异常。</summary>
        public MF2Exception(string message, Exception innerException) : base(message, innerException) { }
    }

    /// <summary>封装格式、版本、长度或保留字段无效。</summary>
    public sealed class MF2FormatException : MF2Exception
    {
        /// <summary>使用错误说明创建异常。</summary>
        public MF2FormatException(string message) : base(message) { }
    }

    /// <summary>密钥错误，或封装头、密文、Tag、路径、顺序曾被改动。</summary>
    public sealed class MF2AuthenticationException : MF2Exception
    {
        /// <summary>使用错误说明创建异常。</summary>
        public MF2AuthenticationException(string message) : base(message) { }
    }

    /// <summary>认证通过，但期望文件类型或应用数据不匹配。</summary>
    public sealed class MF2MetadataException : MF2Exception
    {
        /// <summary>使用错误说明创建异常。</summary>
        public MF2MetadataException(string message) : base(message) { }
    }
}
