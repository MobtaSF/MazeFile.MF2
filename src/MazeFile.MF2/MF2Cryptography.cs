using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace MazeFile
{
    internal static class MF2Cryptography
    {
        // 协议常量不参与 C# 命名或实现优化，修改会破坏既有文件兼容性。
        internal static readonly byte[] Magic = { 0x4d, 0x5a, 0x57, 0x32 }; // MZW2
        internal static readonly byte[] Version2 = { 0x02, 0x00, 0x00, 0x00 };
        internal static readonly byte[] EncryptionInfo = Encoding.ASCII.GetBytes("MF2_V2/encryption-key/v1");
        internal static readonly byte[] AuthenticationInfo = Encoding.ASCII.GetBytes("MF2_V2/authentication-key/v1");
        internal static readonly byte[] MazeInfo = Encoding.ASCII.GetBytes("MF2_V2/maze-key/v1");
        internal static readonly byte[] AuthenticationDomain = Encoding.ASCII.GetBytes("MF2_V2/EtM/v1\0");
        internal static readonly byte[] MazeStepDomain = Encoding.ASCII.GetBytes("MF2_V2/MazeWeave/step/v1\0");

        private static readonly uint[] ChaChaConstants =
        {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
        };

        internal sealed class KeySet : IDisposable
        {
            internal KeySet(byte[] encryptionKey, byte[] authenticationKey, byte[] mazeKey)
            {
                EncryptionKey = encryptionKey;
                AuthenticationKey = authenticationKey;
                MazeKey = mazeKey;
            }
            internal byte[] EncryptionKey { get; }
            internal byte[] AuthenticationKey { get; }
            internal byte[] MazeKey { get; }
            public void Dispose()
            {
                Clear(EncryptionKey); Clear(AuthenticationKey); Clear(MazeKey);
            }
        }

        internal static byte[] RandomBytes(int length)
        {
            if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
            byte[] output = new byte[length];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(output);
            return output;
        }

        internal static byte[] HmacSha256(byte[] key, params byte[][] messages)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            using (IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key))
            {
                foreach (byte[] message in messages)
                {
                    if (message == null) throw new ArgumentNullException(nameof(messages));
                    hmac.AppendData(message);
                }
                return hmac.GetHashAndReset();
            }
        }

        internal static byte[] HkdfExpand(byte[] prk, byte[] info, int outputLength)
        {
            if (prk == null) throw new ArgumentNullException(nameof(prk));
            if (info == null) throw new ArgumentNullException(nameof(info));
            if (outputLength < 0 || outputLength > 255 * 32) throw new ArgumentOutOfRangeException(nameof(outputLength));

            byte[] output = new byte[outputLength];
            byte[] previous = Array.Empty<byte>();
            byte[] counterBytes = new byte[1];
            int offset = 0;
            for (int counter = 1; offset < outputLength; counter++)
            {
                counterBytes[0] = (byte)counter;
                byte[] next = HmacSha256(prk, previous, info, counterBytes);
                Clear(previous);
                previous = next;
                int take = Math.Min(previous.Length, outputLength - offset);
                Buffer.BlockCopy(previous, 0, output, offset, take);
                offset += take;
            }
            Clear(previous);
            return output;
        }

        internal static byte[] HkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outputLength)
        {
            byte[] prk = HmacSha256(salt, ikm);
            try { return HkdfExpand(prk, info, outputLength); }
            finally { Clear(prk); }
        }

        internal static KeySet DeriveKeys(byte[] key, byte[] salt)
        {
            ValidateBytes(key, MF2.KeySize, nameof(key));
            ValidateBytes(salt, MF2.SaltSize, nameof(salt));
            byte[] prk = HmacSha256(salt, key);
            try
            {
                return new KeySet(
                    HkdfExpand(prk, EncryptionInfo, 32),
                    HkdfExpand(prk, AuthenticationInfo, 32),
                    HkdfExpand(prk, MazeInfo, 32));
            }
            finally { Clear(prk); }
        }

        internal static uint RotateLeft32(uint value, int count)
            => (value << count) | (value >> (32 - count));

        private static void QuarterRound(Span<uint> state, int a, int b, int c, int d)
        {
            unchecked
            {
                state[a] += state[b]; state[d] = RotateLeft32(state[d] ^ state[a], 16);
                state[c] += state[d]; state[b] = RotateLeft32(state[b] ^ state[c], 12);
                state[a] += state[b]; state[d] = RotateLeft32(state[d] ^ state[a], 8);
                state[c] += state[d]; state[b] = RotateLeft32(state[b] ^ state[c], 7);
            }
        }

        private static void ChaChaRounds(Span<uint> state)
        {
            for (int i = 0; i < 10; i++)
            {
                QuarterRound(state, 0, 4, 8, 12); QuarterRound(state, 1, 5, 9, 13);
                QuarterRound(state, 2, 6, 10, 14); QuarterRound(state, 3, 7, 11, 15);
                QuarterRound(state, 0, 5, 10, 15); QuarterRound(state, 1, 6, 11, 12);
                QuarterRound(state, 2, 7, 8, 13); QuarterRound(state, 3, 4, 9, 14);
            }
        }

        internal static void HChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce16, Span<byte> output)
        {
            ValidateSpan(key, 32, nameof(key));
            ValidateSpan(nonce16, 16, nameof(nonce16));
            if (output.Length != 32) throw new ArgumentException("HChaCha20 输出必须是 32 字节", nameof(output));
            Span<uint> state = stackalloc uint[16];
            try
            {
                ChaChaConstants.AsSpan().CopyTo(state);
                for (int i = 0; i < 8; i++) state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4, 4));
                for (int i = 0; i < 4; i++) state[12 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce16.Slice(i * 4, 4));
                ChaChaRounds(state);
                for (int i = 0; i < 4; i++)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(i * 4, 4), state[i]);
                    BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(16 + i * 4, 4), state[12 + i]);
                }
            }
            finally { state.Clear(); }
        }

        internal static void ChaCha20Block(
            ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce12, uint counter, Span<byte> destination)
        {
            ValidateSpan(key, 32, nameof(key));
            ValidateSpan(nonce12, 12, nameof(nonce12));
            if (destination.Length != 64) throw new ArgumentException("ChaCha20 块输出必须是 64 字节", nameof(destination));
            Span<uint> initial = stackalloc uint[16];
            Span<uint> working = stackalloc uint[16];
            try
            {
                ChaChaConstants.AsSpan().CopyTo(initial);
                for (int i = 0; i < 8; i++) initial[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4, 4));
                initial[12] = counter;
                for (int i = 0; i < 3; i++) initial[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(i * 4, 4));
                initial.CopyTo(working);
                ChaChaRounds(working);
                unchecked
                {
                    for (int i = 0; i < 16; i++)
                        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(i * 4, 4), working[i] + initial[i]);
                }
            }
            finally { initial.Clear(); working.Clear(); }
        }

        internal static void XChaCha20Xor(
            ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
            ReadOnlySpan<byte> data, Span<byte> output, uint initialCounter = 1)
        {
            ValidateSpan(key, 32, nameof(key));
            ValidateSpan(nonce, MF2.NonceSize, nameof(nonce));
            if (output.Length != data.Length) throw new ArgumentException("输出长度必须与输入一致", nameof(output));

            Span<byte> subkey = stackalloc byte[32];
            Span<byte> nonce12 = stackalloc byte[12];
            Span<byte> stream = stackalloc byte[64];
            try
            {
                nonce12.Clear();
                HChaCha20(key, nonce.Slice(0, 16), subkey);
                nonce.Slice(16, 8).CopyTo(nonce12.Slice(4));
                uint counter = initialCounter;
                for (int offset = 0; offset < data.Length; offset += 64)
                {
                    if (offset > 0 && counter == 0) throw new MF2Exception("明文超出 XChaCha20 计数器上限");
                    ChaCha20Block(subkey, nonce12, counter, stream);
                    int take = Math.Min(64, data.Length - offset);
                    for (int i = 0; i < take; i++) output[offset + i] = (byte)(data[offset + i] ^ stream[i]);
                    counter = unchecked(counter + 1);
                }
            }
            finally { subkey.Clear(); nonce12.Clear(); stream.Clear(); }
        }

        internal static byte[] Slice(byte[] source, int offset, int length)
        {
            byte[] output = new byte[length];
            Buffer.BlockCopy(source, offset, output, 0, length);
            return output;
        }

        internal static bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            if (left.Length != right.Length) return false;
            int difference = 0;
            for (int i = 0; i < left.Length; i++) difference |= left[i] ^ right[i];
            return difference == 0;
        }

        internal static void ValidateBytes(byte[]? value, int size, string name)
        {
            if (value == null) throw new ArgumentNullException(name);
            if (value.Length != size) throw new ArgumentException($"{name} 必须是 {size} 字节", name);
        }

        private static void ValidateSpan(ReadOnlySpan<byte> value, int size, string name)
        {
            if (value.Length != size) throw new ArgumentException($"{name} 必须是 {size} 字节", name);
        }

        internal static void Clear(byte[]? value)
        {
            if (value != null && value.Length != 0) Array.Clear(value, 0, value.Length);
        }
    }
}
