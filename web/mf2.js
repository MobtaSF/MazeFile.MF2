/*
 * MF2 (MazeFile) 浏览器本地内核 — MZW2 容器（V2）
 * 从 MazeFile.MF2 2.0.1 C# 内核逐字节移植。
 * XChaCha20 + HKDF-SHA-256 + HMAC-SHA-256（Encrypt-then-MAC）+ MazeWeave 可逆编织层。
 * 纯 JavaScript 实现，无任何依赖，所有计算在本地完成。
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.MF2 = factory();
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    // ---------- 协议常量（与 C# 一致，不可修改） ----------
    var KeySize = 32, SaltSize = 16, NonceSize = 24, MazeSeedSize = 16;
    var FileTypeSize = 4, AppDataSize = 16, TagSize = 32, HeaderSize = 96;
    var Overhead = HeaderSize + TagSize;
    var MazeTileSize = 256;
    var MinMazeRounds = 2, MaxMazeRounds = 12, DefaultMazeRounds = 6;

    var MAGIC = new Uint8Array([0x4d, 0x5a, 0x57, 0x32]); // "MZW2"
    var VERSION2 = new Uint8Array([0x02, 0x00, 0x00, 0x00]);

    function ascii(str) {
        var out = new Uint8Array(str.length);
        for (var i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0x7f;
        return out;
    }

    var ENC_INFO = ascii('MF2_V2/encryption-key/v1');
    var AUTH_INFO = ascii('MF2_V2/authentication-key/v1');
    var MAZE_INFO = ascii('MF2_V2/maze-key/v1');
    var AUTH_DOMAIN = ascii('MF2_V2/EtM/v1\0');
    var MAZE_STEP_DOMAIN = ascii('MF2_V2/MazeWeave/step/v1\0');

    // ---------- 错误类型 ----------
    function MF2Error(name, message) {
        var err = new Error(message);
        err.name = name;
        return err;
    }
    function formatError(msg) { return MF2Error('MF2FormatError', msg); }
    function authError(msg) { return MF2Error('MF2AuthenticationError', msg); }
    function metadataError(msg) { return MF2Error('MF2MetadataError', msg); }

    // ---------- 小端读写 ----------
    function readU32LE(b, o) {
        return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    }
    function writeU32LE(b, o, v) {
        b[o] = v & 0xff; b[o + 1] = (v >>> 8) & 0xff;
        b[o + 2] = (v >>> 16) & 0xff; b[o + 3] = (v >>> 24) & 0xff;
    }
    function writeU64LE(b, o, v) {
        var low = v % 0x100000000;
        var high = Math.floor(v / 0x100000000);
        writeU32LE(b, o, low >>> 0);
        writeU32LE(b, o + 4, high >>> 0);
    }
    function readU64LE(b, o) {
        return readU32LE(b, o) + readU32LE(b, o + 4) * 0x100000000;
    }

    function concatBytes() {
        var total = 0, i;
        for (i = 0; i < arguments.length; i++) total += arguments[i].length;
        var out = new Uint8Array(total), offset = 0;
        for (i = 0; i < arguments.length; i++) { out.set(arguments[i], offset); offset += arguments[i].length; }
        return out;
    }

    // ---------- SHA-256 ----------
    var SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    function rotr32(v, c) { return ((v >>> c) | (v << (32 - c))) >>> 0; }

    function sha256(data) {
        var h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
        var bitLen = data.length * 8;
        var padded = Math.ceil((data.length + 9) / 64) * 64;
        var msg = new Uint8Array(padded);
        msg.set(data);
        msg[data.length] = 0x80;
        // 长度按 64 位大端写入（实际输入远小于 2^53）
        writeU32LEBE(msg, padded - 4, bitLen >>> 0);
        writeU32LEBE(msg, padded - 8, Math.floor(bitLen / 0x100000000) >>> 0);

        var w = new Uint32Array(64);
        for (var block = 0; block < padded; block += 64) {
            for (var t = 0; t < 16; t++) {
                w[t] = ((msg[block + t * 4] << 24) | (msg[block + t * 4 + 1] << 16) |
                        (msg[block + t * 4 + 2] << 8) | msg[block + t * 4 + 3]) >>> 0;
            }
            for (t = 16; t < 64; t++) {
                var s0 = (rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >>> 3)) >>> 0;
                var s1 = (rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >>> 10)) >>> 0;
                w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
            }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (t = 0; t < 64; t++) {
                var S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
                var ch = ((e & f) ^ (~e & g)) >>> 0;
                var t1 = (hh + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
                var S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
                var maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
                var t2 = (S0 + maj) >>> 0;
                hh = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
            h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
        }
        var out = new Uint8Array(32);
        for (var i = 0; i < 8; i++) writeU32LEBE(out, i * 4, h[i]);
        return out;
    }

    function writeU32LEBE(b, o, v) { // 大端写 32 位（供 SHA-256 使用）
        b[o] = (v >>> 24) & 0xff; b[o + 1] = (v >>> 16) & 0xff;
        b[o + 2] = (v >>> 8) & 0xff; b[o + 3] = v & 0xff;
    }

    // ---------- HMAC-SHA-256 / HKDF ----------
    function hmacSha256(key) {
        // 用法：hmacSha256(key, msg1, msg2, ...)
        if (key.length > 64) key = sha256(key);
        var k = new Uint8Array(64);
        k.set(key);
        var ipad = new Uint8Array(64), opad = new Uint8Array(64);
        for (var i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
        var innerParts = [ipad], outerFirst;
        for (i = 1; i < arguments.length; i++) innerParts.push(arguments[i]);
        var inner = sha256(concatBytes.apply(null, innerParts));
        outerFirst = concatBytes(opad, inner);
        return sha256(outerFirst);
    }

    function hkdfExpand(prk, info, outLen) {
        var out = new Uint8Array(outLen);
        var prev = new Uint8Array(0);
        var offset = 0;
        for (var counter = 1; offset < outLen; counter++) {
            prev = hmacSha256(prk, prev, info, new Uint8Array([counter]));
            var take = Math.min(prev.length, outLen - offset);
            out.set(prev.subarray(0, take), offset);
            offset += take;
        }
        return out;
    }

    function deriveKeys(key, salt) {
        if (key.length !== KeySize) throw new Error('密钥必须是 32 字节');
        if (salt.length !== SaltSize) throw new Error('Salt 必须是 16 字节');
        var prk = hmacSha256(salt, key);
        return {
            encryptionKey: hkdfExpand(prk, ENC_INFO, 32),
            authenticationKey: hkdfExpand(prk, AUTH_INFO, 32),
            mazeKey: hkdfExpand(prk, MAZE_INFO, 32)
        };
    }

    // ---------- ChaCha20 / XChaCha20 ----------
    var CHACHA_CONST = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

    function rotl32(v, c) { return ((v << c) | (v >>> (32 - c))) >>> 0; }

    function quarterRound(s, a, b, c, d) {
        s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
        s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
        s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
        s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
    }

    function chaChaRounds(s) {
        for (var i = 0; i < 10; i++) {
            quarterRound(s, 0, 4, 8, 12); quarterRound(s, 1, 5, 9, 13);
            quarterRound(s, 2, 6, 10, 14); quarterRound(s, 3, 7, 11, 15);
            quarterRound(s, 0, 5, 10, 15); quarterRound(s, 1, 6, 11, 12);
            quarterRound(s, 2, 7, 8, 13); quarterRound(s, 3, 4, 9, 14);
        }
    }

    function hChaCha20(key, nonce16) {
        var s = new Uint32Array(16);
        for (var i = 0; i < 4; i++) s[i] = CHACHA_CONST[i];
        for (i = 0; i < 8; i++) s[4 + i] = readU32LE(key, i * 4);
        for (i = 0; i < 4; i++) s[12 + i] = readU32LE(nonce16, i * 4);
        chaChaRounds(s);
        var out = new Uint8Array(32);
        for (i = 0; i < 4; i++) {
            writeU32LE(out, i * 4, s[i]);
            writeU32LE(out, 16 + i * 4, s[12 + i]);
        }
        return out;
    }

    function chaCha20Block(key, nonce12, counter) {
        var init = new Uint32Array(16);
        var i;
        for (i = 0; i < 4; i++) init[i] = CHACHA_CONST[i];
        for (i = 0; i < 8; i++) init[4 + i] = readU32LE(key, i * 4);
        init[12] = counter >>> 0;
        for (i = 0; i < 3; i++) init[13 + i] = readU32LE(nonce12, i * 4);
        var w = Uint32Array.from(init);
        chaChaRounds(w);
        var out = new Uint8Array(64);
        for (i = 0; i < 16; i++) writeU32LE(out, i * 4, (w[i] + init[i]) >>> 0);
        return out;
    }

    function xChaCha20Xor(key, nonce, data) {
        var subkey = hChaCha20(key, nonce.subarray(0, 16));
        var nonce12 = new Uint8Array(12);
        nonce12.set(nonce.subarray(16, 24), 4);
        var out = new Uint8Array(data.length);
        var counter = 1;
        for (var offset = 0; offset < data.length; offset += 64) {
            var stream = chaCha20Block(subkey, nonce12, counter);
            var take = Math.min(64, data.length - offset);
            for (var i = 0; i < take; i++) out[offset + i] = data[offset + i] ^ stream[i];
            counter = (counter + 1) >>> 0;
        }
        return out;
    }

    // ---------- MazeWeave ----------
    // xorshift128 磁带：每个 tile/round/phase 由 HMAC-SHA-256 独立播种
    function makeTape(mazeKey, mazeSeed, tileIndex, round, phase, tileLength) {
        var ib = new Uint8Array(4);
        writeU32LE(ib, 0, tileIndex >>> 0);
        var rp = new Uint8Array([round & 0xff, phase & 0xff]);
        var lb = new Uint8Array(4);
        writeU32LE(lb, 0, tileLength >>> 0);
        var d = hmacSha256(mazeKey, MAZE_STEP_DOMAIN, mazeSeed, ib, rp, lb);
        var x = (readU32LE(d, 0) ^ readU32LE(d, 16) ^ 0x6d617a65) >>> 0;
        var y = (readU32LE(d, 4) ^ readU32LE(d, 20) ^ 0x77656176) >>> 0;
        var z = (readU32LE(d, 8) ^ readU32LE(d, 24) ^ 0x4d463256) >>> 0;
        var w = (readU32LE(d, 12) ^ readU32LE(d, 28) ^ 0x32000000) >>> 0;
        if (((x | y | z | w) >>> 0) === 0) w = 0x6d617a65;
        return function next() {
            var t = (x ^ (x << 11)) >>> 0;
            x = y; y = z; z = w;
            w = (w ^ (w >>> 19) ^ t ^ (t >>> 8)) >>> 0;
            return w;
        };
    }

    function rotl8(v, c) {
        c &= 7;
        return ((v << c) | (v >>> ((8 - c) & 7))) & 0xff;
    }

    function mazeF(value, control) {
        var z = (value ^ (control & 0xff)) & 0xff;
        z = (z * 0x5d + ((control >>> 8) & 0xff)) & 0xff;
        z = (z ^ rotl8(z, (control >>> 16) & 7) ^ ((control >>> 24) & 0xff)) & 0xff;
        return z;
    }

    function applyMazeGate(data, a, b, control, inverse) {
        var left = data[a], right = data[b], t;
        var second = rotl32(control, 13);
        if (!inverse) {
            t = left; left = right; right = t ^ mazeF(right, control);
            t = left; left = right; right = t ^ mazeF(right, second);
        } else {
            t = right ^ mazeF(left, second); right = left; left = t;
            t = right ^ mazeF(left, control); right = left; left = t;
        }
        data[a] = left & 0xff; data[b] = right & 0xff;
    }

    function makeMazePath(length, next) {
        var path = new Int32Array(length);
        var cursor = 0;
        for (var start = 0; start < length; start += 4) {
            var groupLength = Math.min(4, length - start);
            var control = next();
            var reverse = (control & 1) !== 0;
            var rotation = groupLength > 1 ? ((control >>> 1) % groupLength) : 0;
            for (var i = 0; i < groupLength; i++) {
                var groupIndex = (i + rotation) % groupLength;
                var groupOffset = reverse ? groupLength - 1 - groupIndex : groupIndex;
                path[cursor++] = start + groupOffset;
            }
        }
        return path;
    }

    function pathLayer(data, mazeKey, mazeSeed, tileIndex, round, inverse) {
        var next = makeTape(mazeKey, mazeSeed, tileIndex, round, 1, data.length);
        var path = makeMazePath(data.length, next);
        var n = Math.max(0, data.length - 1);
        var controls = new Uint32Array(n);
        for (var i = 0; i < n; i++) controls[i] = next();
        if (!inverse) {
            for (i = 0; i < n; i++) applyMazeGate(data, path[i], path[i + 1], controls[i], false);
        } else {
            for (i = n - 1; i >= 0; i--) applyMazeGate(data, path[i], path[i + 1], controls[i], true);
        }
    }

    function laneLayer(data, mazeKey, mazeSeed, tileIndex, round, inverse) {
        var next = makeTape(mazeKey, mazeSeed, tileIndex, round, 2, data.length);
        for (var lane = 0; lane < 4; lane++) {
            var count = data.length <= lane ? 0 : Math.floor((data.length - 1 - lane) / 4) + 1;
            if (count === 0) continue;
            var offset = next() % count;
            var values = new Uint8Array(count);
            for (var i = 0; i < count; i++) values[i] = data[lane + i * 4];
            if (!inverse) {
                for (i = 0; i < count; i++) data[lane + ((i + offset) % count) * 4] = values[i];
            } else {
                for (i = 0; i < count; i++) data[lane + i * 4] = values[(i + offset) % count];
            }
        }
    }

    function mirrorLayer(data, mazeKey, mazeSeed, tileIndex, round) {
        var next = makeTape(mazeKey, mazeSeed, tileIndex, round, 3, data.length);
        var pairs = data.length >> 1;
        for (var i = 0; i < pairs; i++) {
            if ((next() & 1) !== 0) {
                var opp = data.length - 1 - i;
                var t = data[i]; data[i] = data[opp]; data[opp] = t;
            }
        }
    }

    // 对输入做 MazeWeave 变换，返回新数组；inverse=true 为逆向还原
    function mazeWeaveTransform(input, mazeKey, mazeSeed, rounds, inverse) {
        validateRounds(rounds);
        var output = Uint8Array.from(input);
        if (output.length === 0) return output;
        for (var offset = 0, tileIndex = 0; offset < output.length; offset += MazeTileSize, tileIndex++) {
            var tileLength = Math.min(MazeTileSize, output.length - offset);
            var data = output.subarray(offset, offset + tileLength);
            var round;
            if (!inverse) {
                for (round = 0; round < rounds; round++) {
                    pathLayer(data, mazeKey, mazeSeed, tileIndex, round, false);
                    laneLayer(data, mazeKey, mazeSeed, tileIndex, round, false);
                    mirrorLayer(data, mazeKey, mazeSeed, tileIndex, round);
                }
            } else {
                for (round = rounds - 1; round >= 0; round--) {
                    mirrorLayer(data, mazeKey, mazeSeed, tileIndex, round);
                    laneLayer(data, mazeKey, mazeSeed, tileIndex, round, true);
                    pathLayer(data, mazeKey, mazeSeed, tileIndex, round, true);
                }
            }
        }
        return output;
    }

    function validateRounds(rounds) {
        if (!Number.isInteger(rounds) || rounds < MinMazeRounds || rounds > MaxMazeRounds) {
            throw new Error('MazeWeave 轮数必须是 ' + MinMazeRounds + '–' + MaxMazeRounds + ' 的整数');
        }
    }

    // ---------- 工具 ----------
    function randomBytes(length) {
        var out = new Uint8Array(length);
        crypto.getRandomValues(out);
        return out;
    }

    function fixedTimeEquals(a, b) {
        if (a.length !== b.length) return false;
        var diff = 0;
        for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff === 0;
    }

    function computeTag(authenticationKey, header, ciphertext) {
        return hmacSha256(authenticationKey, AUTH_DOMAIN, header, ciphertext);
    }

    // ---------- 公开 API ----------
    function generateKey() { return randomBytes(KeySize); }

    function encrypt(plaintext, key, options) {
        if (!(plaintext instanceof Uint8Array)) throw new Error('明文必须是 Uint8Array');
        if (!key || key.length !== KeySize) throw new Error('密钥必须是 32 字节');
        options = options || {};
        var salt = options.salt || randomBytes(SaltSize);
        var nonce = options.nonce || randomBytes(NonceSize);
        var mazeSeed = options.mazeSeed || randomBytes(MazeSeedSize);
        var fileType = options.fileType || ascii('SAVE');
        var appData = options.appData || new Uint8Array(AppDataSize);
        var rounds = options.mazeRounds == null ? DefaultMazeRounds : options.mazeRounds;
        validateRounds(rounds);
        if (salt.length !== SaltSize || nonce.length !== NonceSize || mazeSeed.length !== MazeSeedSize)
            throw new Error('Salt / Nonce / MazeSeed 长度不正确');
        if (fileType.length !== FileTypeSize) throw new Error('FileType 必须是 4 字节');
        if (appData.length !== AppDataSize) throw new Error('AppData 必须是 16 字节');

        var pkg = new Uint8Array(HeaderSize + plaintext.length + TagSize);
        pkg.set(MAGIC, 0);
        pkg.set(salt, 4);
        pkg.set(nonce, 20);
        pkg.set(mazeSeed, 44);
        pkg.set(VERSION2, 60);
        pkg.set(fileType, 64);
        writeU64LE(pkg, 68, plaintext.length);
        pkg.set(appData, 76);
        pkg[92] = rounds;
        // 93–95 保留为零

        var keys = deriveKeys(key, salt);
        var ciphertext = xChaCha20Xor(keys.encryptionKey, nonce, plaintext);
        var header = pkg.subarray(0, HeaderSize);
        var tag = computeTag(keys.authenticationKey, header, ciphertext);
        pkg.set(ciphertext, HeaderSize);
        pkg.set(tag, HeaderSize + plaintext.length);
        var woven = mazeWeaveTransform(pkg.subarray(HeaderSize), keys.mazeKey, mazeSeed, rounds, false);
        pkg.set(woven, HeaderSize);
        return pkg;
    }

    function decrypt(pkg, key, options) {
        if (!(pkg instanceof Uint8Array)) throw new Error('封装必须是 Uint8Array');
        if (!key || key.length !== KeySize) throw new Error('密钥必须是 32 字节');
        options = options || {};
        if (pkg.length < Overhead || !fixedTimeEquals(pkg.subarray(0, 4), MAGIC))
            throw formatError('不是有效的 MZW2 文件，或文件已被截断');
        if (!fixedTimeEquals(pkg.subarray(60, 64), VERSION2))
            throw formatError('不支持的 MF2 文件版本');
        var declaredLength = readU64LE(pkg, 68);
        if (declaredLength !== pkg.length - Overhead)
            throw formatError('文件声明长度与编织负载长度不一致');
        var rounds = pkg[92];
        if (rounds < MinMazeRounds || rounds > MaxMazeRounds)
            throw formatError('文件中的 MazeWeave 轮数无效');
        if (pkg[93] !== 0 || pkg[94] !== 0 || pkg[95] !== 0)
            throw formatError('MF2 保留标志必须为零');

        var salt = pkg.slice(4, 4 + SaltSize);
        var nonce = pkg.slice(20, 20 + NonceSize);
        var mazeSeed = pkg.slice(44, 44 + MazeSeedSize);
        var fileType = pkg.slice(64, 64 + FileTypeSize);
        var appData = pkg.slice(76, 76 + AppDataSize);

        // 期望元数据先校验长度，实际比较必须在 HMAC 通过之后
        var expectedFileType = options.expectedFileType || null;
        var expectedAppData = options.expectedAppData || null;
        if (expectedFileType && expectedFileType.length !== FileTypeSize)
            throw new Error('期望文件类型必须是 4 字节');
        if (expectedAppData && expectedAppData.length !== AppDataSize)
            throw new Error('期望应用数据必须是 16 字节');

        var keys = deriveKeys(key, salt);
        var innerBody = mazeWeaveTransform(pkg.subarray(HeaderSize), keys.mazeKey, mazeSeed, rounds, true);
        var ciphertextLength = innerBody.length - TagSize;
        var ciphertext = innerBody.subarray(0, ciphertextLength);
        var actualTag = computeTag(keys.authenticationKey, pkg.subarray(0, HeaderSize), ciphertext);
        if (!fixedTimeEquals(actualTag, innerBody.subarray(ciphertextLength)))
            throw authError('认证失败：密钥错误，或文件内容、路径、顺序、长度曾被改动');
        // 认证通过后才比对元数据，任何不匹配都不返回明文
        if (expectedFileType && !fixedTimeEquals(fileType, expectedFileType))
            throw metadataError('认证通过，但文件类型不符合要求');
        if (expectedAppData && !fixedTimeEquals(appData, expectedAppData))
            throw metadataError('认证通过，但应用数据不符合要求');
        var plaintext = xChaCha20Xor(keys.encryptionKey, nonce, ciphertext);
        return {
            plaintext: plaintext,
            salt: salt,
            nonce: nonce,
            mazeSeed: mazeSeed,
            mazeRounds: rounds,
            fileType: fileType,
            appData: appData,
            plaintextLength: plaintext.length,
            version: 2
        };
    }

    // ---------- 编解码辅助 ----------
    function bytesToHex(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
        return s;
    }

    function bytesToBase64(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        return btoa(s);
    }

    function hexToBytes(hex) {
        hex = hex.replace(/\s+/g, '');
        if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) return null;
        var out = new Uint8Array(hex.length / 2);
        for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
        return out;
    }

    function base64ToBytes(b64) {
        b64 = b64.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4 !== 0) b64 += '=';
        var bin;
        try { bin = atob(b64); } catch (e) { return null; }
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    return {
        KeySize: KeySize,
        SaltSize: SaltSize,
        NonceSize: NonceSize,
        MazeSeedSize: MazeSeedSize,
        HeaderSize: HeaderSize,
        Overhead: Overhead,
        MinMazeRounds: MinMazeRounds,
        MaxMazeRounds: MaxMazeRounds,
        DefaultMazeRounds: DefaultMazeRounds,
        generateKey: generateKey,
        encrypt: encrypt,
        decrypt: decrypt,
        mazeWeave: function (input, mazeKey, mazeSeed, rounds) {
            return mazeWeaveTransform(input, mazeKey, mazeSeed, rounds == null ? DefaultMazeRounds : rounds, false);
        },
        mazeUnweave: function (input, mazeKey, mazeSeed, rounds) {
            return mazeWeaveTransform(input, mazeKey, mazeSeed, rounds == null ? DefaultMazeRounds : rounds, true);
        },
        bytesToHex: bytesToHex,
        bytesToBase64: bytesToBase64,
        hexToBytes: hexToBytes,
        base64ToBytes: base64ToBytes,
        // 仅用于测试的内部导出
        _test: {
            sha256: sha256,
            hmacSha256: hmacSha256,
            hkdfExpand: hkdfExpand,
            hChaCha20: hChaCha20,
            chaCha20Block: chaCha20Block,
            xChaCha20Xor: xChaCha20Xor,
            deriveKeys: deriveKeys,
            ascii: ascii
        }
    };
});
