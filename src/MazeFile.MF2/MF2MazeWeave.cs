using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace MazeFile
{
    internal static class MF2MazeWeave
    {
        private struct MazeTape
        {
            private uint _x;
            private uint _y;
            private uint _z;
            private uint _w;

            internal static MazeTape Create(
                IncrementalHash hmac, ReadOnlySpan<byte> mazeSeed,
                int tileIndex, int round, int phase, int tileLength)
            {
                Span<byte> integerBytes = stackalloc byte[4];
                Span<byte> roundPhase = stackalloc byte[2];
                Span<byte> digest = stackalloc byte[32];
                try
                {
                    hmac.AppendData(MF2Cryptography.MazeStepDomain);
                    hmac.AppendData(mazeSeed);
                    BinaryPrimitives.WriteUInt32LittleEndian(integerBytes, unchecked((uint)tileIndex));
                    hmac.AppendData(integerBytes);
                    roundPhase[0] = (byte)round; roundPhase[1] = (byte)phase;
                    hmac.AppendData(roundPhase);
                    BinaryPrimitives.WriteUInt32LittleEndian(integerBytes, unchecked((uint)tileLength));
                    hmac.AppendData(integerBytes);
                    if (!hmac.TryGetHashAndReset(digest, out int written) || written != 32)
                        throw new MF2Exception("HMAC-SHA-256 输出长度异常");

                    MazeTape tape = new MazeTape
                    {
                        _x = BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(0, 4)) ^
                             BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(16, 4)) ^ 0x6d617a65,
                        _y = BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(4, 4)) ^
                             BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(20, 4)) ^ 0x77656176,
                        _z = BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(8, 4)) ^
                             BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(24, 4)) ^ 0x4d463256,
                        _w = BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(12, 4)) ^
                             BinaryPrimitives.ReadUInt32LittleEndian(digest.Slice(28, 4)) ^ 0x32000000
                    };
                    if ((tape._x | tape._y | tape._z | tape._w) == 0) tape._w = 0x6d617a65;
                    return tape;
                }
                finally { integerBytes.Clear(); roundPhase.Clear(); digest.Clear(); }
            }

            internal uint NextUInt32()
            {
                uint t = _x ^ (_x << 11);
                _x = _y; _y = _z; _z = _w;
                _w = _w ^ (_w >> 19) ^ t ^ (t >> 8);
                return _w;
            }
        }

        internal static void ValidateRounds(int rounds)
        {
            if (rounds < MF2.MinMazeRounds || rounds > MF2.MaxMazeRounds)
                throw new ArgumentOutOfRangeException(nameof(rounds),
                    $"MazeWeave 轮数必须是 {MF2.MinMazeRounds}–{MF2.MaxMazeRounds} 的整数");
        }

        internal static void Transform(
            ReadOnlySpan<byte> input, Span<byte> output, byte[] mazeKey,
            byte[] mazeSeed, int rounds, bool inverse)
        {
            MF2Cryptography.ValidateBytes(mazeKey, 32, nameof(mazeKey));
            MF2Cryptography.ValidateBytes(mazeSeed, MF2.MazeSeedSize, nameof(mazeSeed));
            if (output.Length != input.Length) throw new ArgumentException("输出长度必须与输入一致", nameof(output));
            ValidateRounds(rounds);
            if (input.Length == 0) return;

            int[]? pathPool = null;
            uint[]? controlPool = null;
            byte[]? lanePool = null;
            try
            {
                pathPool = ArrayPool<int>.Shared.Rent(MF2.MazeTileSize);
                controlPool = ArrayPool<uint>.Shared.Rent(MF2.MazeTileSize - 1);
                lanePool = ArrayPool<byte>.Shared.Rent(MF2.MazeTileSize / 4);
                using (IncrementalHash tapeHash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, mazeKey))
                {
                    input.CopyTo(output);
                    for (int offset = 0, tileIndex = 0; offset < output.Length; offset += MF2.MazeTileSize, tileIndex++)
                    {
                        int tileLength = Math.Min(MF2.MazeTileSize, output.Length - offset);
                        Span<byte> data = output.Slice(offset, tileLength);
                        if (!inverse)
                        {
                            for (int round = 0; round < rounds; round++)
                            {
                                PathLayer(data, tapeHash, mazeSeed, tileIndex, round, false, pathPool, controlPool);
                                LaneLayer(data, tapeHash, mazeSeed, tileIndex, round, false, lanePool);
                                MirrorLayer(data, tapeHash, mazeSeed, tileIndex, round);
                            }
                        }
                        else
                        {
                            for (int round = rounds - 1; round >= 0; round--)
                            {
                                MirrorLayer(data, tapeHash, mazeSeed, tileIndex, round);
                                LaneLayer(data, tapeHash, mazeSeed, tileIndex, round, true, lanePool);
                                PathLayer(data, tapeHash, mazeSeed, tileIndex, round, true, pathPool, controlPool);
                            }
                        }
                    }
                }
            }
            finally
            {
                if (pathPool != null)
                {
                    Array.Clear(pathPool, 0, MF2.MazeTileSize); ArrayPool<int>.Shared.Return(pathPool);
                }
                if (controlPool != null)
                {
                    Array.Clear(controlPool, 0, MF2.MazeTileSize - 1); ArrayPool<uint>.Shared.Return(controlPool);
                }
                if (lanePool != null)
                {
                    Array.Clear(lanePool, 0, MF2.MazeTileSize / 4); ArrayPool<byte>.Shared.Return(lanePool);
                }
            }
        }

        internal static int[] PreviewPath(byte[] key, byte[] salt, byte[] mazeSeed, int length, int round)
        {
            MF2Cryptography.ValidateBytes(key, MF2.KeySize, nameof(key));
            MF2Cryptography.ValidateBytes(salt, MF2.SaltSize, nameof(salt));
            MF2Cryptography.ValidateBytes(mazeSeed, MF2.MazeSeedSize, nameof(mazeSeed));
            if (length < 1 || length > MF2.MazeTileSize)
                throw new ArgumentOutOfRangeException(nameof(length), "预览长度必须是 1–256 字节");
            if (round < 0 || round >= MF2.MaxMazeRounds) throw new ArgumentOutOfRangeException(nameof(round));

            using (MF2Cryptography.KeySet keys = MF2Cryptography.DeriveKeys(key, salt))
            using (IncrementalHash tapeHash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.MazeKey))
            {
                MazeTape tape = MazeTape.Create(tapeHash, mazeSeed, 0, round, 1, length);
                int[] path = new int[length];
                MakeMazePath(path, ref tape);
                return path;
            }
        }

        private static void MakeMazePath(Span<int> path, ref MazeTape tape)
        {
            int cursor = 0;
            for (int start = 0; start < path.Length; start += 4)
            {
                int groupLength = Math.Min(4, path.Length - start);
                uint control = tape.NextUInt32();
                bool reverse = (control & 1) != 0;
                int rotation = groupLength > 1 ? (int)((control >> 1) % (uint)groupLength) : 0;
                for (int i = 0; i < groupLength; i++)
                {
                    int groupIndex = (i + rotation) % groupLength;
                    int groupOffset = reverse ? groupLength - 1 - groupIndex : groupIndex;
                    path[cursor++] = start + groupOffset;
                }
            }
        }

        private static int RotateLeft8(int value, int count)
        {
            count &= 7;
            return ((value << count) | (value >> ((8 - count) & 7))) & 0xff;
        }

        private static byte MazeF(byte value, uint control)
        {
            int z = (value ^ (int)(control & 0xff)) & 0xff;
            z = unchecked(z * 0x5d + (int)((control >> 8) & 0xff)) & 0xff;
            z = (z ^ RotateLeft8(z, (int)((control >> 16) & 7)) ^ (int)((control >> 24) & 0xff)) & 0xff;
            return (byte)z;
        }

        private static void ApplyMazeGate(Span<byte> data, int a, int b, uint control, bool inverse)
        {
            int left = data[a], right = data[b];
            uint secondControl = MF2Cryptography.RotateLeft32(control, 13);
            if (!inverse)
            {
                int temporary = left; left = right; right = temporary ^ MazeF((byte)right, control);
                temporary = left; left = right; right = temporary ^ MazeF((byte)right, secondControl);
            }
            else
            {
                int temporary = right ^ MazeF((byte)left, secondControl); right = left; left = temporary;
                temporary = right ^ MazeF((byte)left, control); right = left; left = temporary;
            }
            data[a] = (byte)left; data[b] = (byte)right;
        }

        private static void PathLayer(
            Span<byte> data, IncrementalHash tapeHash, ReadOnlySpan<byte> mazeSeed,
            int tileIndex, int round, bool inverse, Span<int> pathStorage, Span<uint> controlStorage)
        {
            MazeTape tape = MazeTape.Create(tapeHash, mazeSeed, tileIndex, round, 1, data.Length);
            Span<int> path = pathStorage.Slice(0, data.Length);
            MakeMazePath(path, ref tape);
            Span<uint> controls = controlStorage.Slice(0, Math.Max(0, data.Length - 1));
            for (int i = 0; i < controls.Length; i++) controls[i] = tape.NextUInt32();
            if (!inverse)
            {
                for (int i = 0; i < controls.Length; i++) ApplyMazeGate(data, path[i], path[i + 1], controls[i], false);
            }
            else
            {
                for (int i = controls.Length - 1; i >= 0; i--) ApplyMazeGate(data, path[i], path[i + 1], controls[i], true);
            }
        }

        private static void LaneLayer(
            Span<byte> data, IncrementalHash tapeHash, ReadOnlySpan<byte> mazeSeed,
            int tileIndex, int round, bool inverse, Span<byte> valueStorage)
        {
            MazeTape tape = MazeTape.Create(tapeHash, mazeSeed, tileIndex, round, 2, data.Length);
            for (int lane = 0; lane < 4; lane++)
            {
                int count = data.Length <= lane ? 0 : ((data.Length - 1 - lane) / 4) + 1;
                if (count == 0) continue;
                int offset = (int)(tape.NextUInt32() % (uint)count);
                Span<byte> values = valueStorage.Slice(0, count);
                for (int i = 0; i < count; i++) values[i] = data[lane + i * 4];
                if (!inverse)
                {
                    for (int i = 0; i < count; i++) data[lane + ((i + offset) % count) * 4] = values[i];
                }
                else
                {
                    for (int i = 0; i < count; i++) data[lane + i * 4] = values[(i + offset) % count];
                }
            }
        }

        private static void MirrorLayer(
            Span<byte> data, IncrementalHash tapeHash, ReadOnlySpan<byte> mazeSeed, int tileIndex, int round)
        {
            MazeTape tape = MazeTape.Create(tapeHash, mazeSeed, tileIndex, round, 3, data.Length);
            int pairs = data.Length / 2;
            for (int i = 0; i < pairs; i++)
            {
                if ((tape.NextUInt32() & 1) != 0)
                {
                    int opposite = data.Length - 1 - i;
                    byte temporary = data[i]; data[i] = data[opposite]; data[opposite] = temporary;
                }
            }
        }
    }
}
