# MF2 V2 Protocol Specification
Canonical specification maintained at: https://www.clarlan.com/mf2/spec
The copy in the GitHub repository is a synchronized mirror.

> **Document name**: MF2 V2 Protocol Specification  
> **Container identifier**: `MZW2`  
> **File extension**: `.mf2`  
> **Protocol version**: V2  
> **Document version**: 1.0.2  
> **Publication date**: 2026-12-04  
> **Document status**: Stable Protocol Specification  
> **Applicable implementations**: MazeFile MF2 V2 browser reference implementation, MazeFile.MF2 2.0.1, and compatible implementations

## 1. Disclaimer

MF2 V2 is a custom file encapsulation and encryption protocol. It is not a standard developed by the IETF, ISO, NIST, or any other standards organization, and its use of standard cryptographic components does not automatically make it an industry standard.

**As of the publication date of this document, neither the overall MF2 V2 protocol, the custom MazeWeave construction, nor its reference implementations have undergone an independent third-party cryptographic audit.** Fixed test vectors, randomized round-trip testing, reversibility testing, observations of avalanche behavior, and tamper-rejection tests are useful only for verifying implementation consistency and selected functional behavior. They do not constitute a proof of cryptographic security.

MazeWeave, the xorshift128 control tape, dynamic paths, Feistel gates, lane rotations, and mirror folding are custom reversible constructions. **They MUST NOT be treated as standalone security primitives that have undergone cryptanalysis.** The fundamental confidentiality and integrity boundaries of MF2 V2 are provided by standard components including XChaCha20, HKDF-SHA-256, and HMAC-SHA-256. Even if MazeWeave is completely reversed, an attacker should obtain only the standard-kernel ciphertext and authentication tag, without thereby gaining the ability to bypass encryption or authentication.

This protocol makes no claim to resist the following attacks or scenarios:

- An attacker who controls the client device extracting the master key, subkeys, or plaintext from memory;
- Modification, patching, or replacement of client program logic;
- Dumping plaintext after legitimate decryption;
- Complete rollback to an older valid file in the absence of external trusted state;
- Side channels, fault injection, malicious execution environments, or operating-system-level attacks;
- User misuse of low-entropy passwords, key disclosure, or insecure key storage;
- Consequences arising from implementation defects, random-number-generator failure, or an insecure execution environment.

MF2 V2 can be used to protect the confidentiality and integrity of game files, saved games, and general data, but **it SHOULD NOT be described as a solution that can independently and completely prevent cheating in single-player games**. Production systems must also incorporate appropriate key management, integrity policies, version management, anti-rollback mechanisms, and other necessary security measures.

Users are responsible for evaluating whether the protocol and its implementations are suitable for their threat model. To the extent permitted by applicable law, the authors and contributors accept no liability for direct or indirect losses arising from the use, misuse, or inability to use this protocol or its reference implementations.

## Table of Contents

1. [Disclaimer](#1-disclaimer)
2. [Overview](#2-overview)
3. [Normative Terminology and Basic Conventions](#3-normative-terminology-and-basic-conventions)
4. [Keys and Random Parameters](#4-keys-and-random-parameters)
5. [Key Derivation](#5-key-derivation)
6. [MZW2 Container Format](#6-mzw2-container-format)
7. [Standard Cryptographic Kernel](#7-standard-cryptographic-kernel)
8. [MazeWeave Specification](#8-mazeweave-specification)
9. [Encryption Procedure](#9-encryption-procedure)
10. [Decryption and Authentication Procedure](#10-decryption-and-authentication-procedure)
11. [Error Handling](#11-error-handling)
12. [Implementation Requirements](#12-implementation-requirements)
13. [Security Considerations](#13-security-considerations)
14. [Test Vectors](#14-test-vectors)
15. [Compatibility and Versioning Policy](#15-compatibility-and-versioning-policy)
16. [Conformance Checklist](#16-conformance-checklist)
17. [References](#17-references)
18. [Document Change Log](#18-document-change-log)

## 2. Overview

### 2.1 Naming Conventions

| Name | Meaning | Included in the wire protocol |
|---|---|---:|
| `MF2` | Formal name of the product, algorithm architecture, and public API | No |
| `V2` | Generation identifier for the current protocol and implementation | Yes, through the version field and domain-separation strings |
| `MZW2` | Four-byte internal container identifier in the file header | Yes |
| `.mf2` | File extension used externally | No; it is only a file-naming convention |
| `MazeWeave` | Custom reversible weaving layer surrounding the standard-kernel ciphertext and tag | Yes |

V2 distinguishes protocol and implementation versions only. It SHOULD NOT be appended to formal public C# type names. For example, the public entry point MUST be `MF2`, not `Mf2V2`.

### 2.2 Design Goals

MF2 V2 is intended to achieve the following goals simultaneously:

1. Establish fundamental security boundaries using well-established cryptographic components;
2. Use MazeWeave to provide an original, reversible file-transformation structure with visualization potential;
3. Authenticate file contents, metadata, length, round count, paths, and ordering;
4. Avoid calculating or returning candidate plaintext until authentication and optional metadata checks have all succeeded;
5. Enable byte-for-byte interoperability between implementations in different languages;
6. Provide an explicit, testable, and extensible container format that does not permit silent downgrade.

### 2.3 Non-Goals

MF2 V2 does not attempt to:

- Replace established cryptographic primitives with custom constructions;
- Interpret the MazeWeave round count as a quantifiable measure of cryptographic strength;
- Provide password hashing, password-strength evaluation, or password recovery;
- Provide digital signatures, non-repudiation, or public-key exchange;
- Hide a key in a standalone client such that an attacker can never extract it;
- Provide anti-rollback, remote attestation, or trusted-execution capabilities;
- Provide constant-memory streaming in the current reference format.

### 2.4 Architectural Overview

MF2 V2 uses a two-layer structure:

```text
┌─────────────────────────────────────────────────────────────┐
│ MZW2 cleartext header                                       │
│ Magic / Salt / Nonce / MazeSeed / Version / Metadata / ... │
├─────────────────────────────────────────────────────────────┤
│ MazeWeave-woven payload                                     │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ XChaCha20 Ciphertext                                   │ │
│ ├─────────────────────────────────────────────────────────┤ │
│ │ HMAC-SHA-256 Tag (32 bytes)                            │ │
│ └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

Encryption order:

```text
Input a 32-byte master key and plaintext
→ Generate random Salt, Nonce, and MazeSeed
→ Derive independent encryption, authentication, and maze subkeys with HKDF
→ Encrypt the plaintext with XChaCha20
→ Compute HMAC-SHA-256 over the complete cleartext header and raw ciphertext
→ Concatenate ciphertext || tag
→ Apply MazeWeave to the entire result
→ Output the MZW2 package
```

Decryption order:

```text
Validate container format, version, length, round count, and reserved fields
→ Derive the three subkeys
→ Reverse MazeWeave
→ Recover the raw ciphertext and Tag
→ Verify HMAC-SHA-256
→ Check optional expected FileType and AppData values
→ Perform XChaCha20 decryption only after all checks succeed
→ Return the plaintext and authenticated metadata
```

## 3. Normative Terminology and Basic Conventions

### 3.1 Normative Terminology

The key words in this document have the following meanings:

- **MUST**: an absolute requirement;
- **MUST NOT**: an absolute prohibition;
- **SHOULD**: normally required, but may be departed from for a known and valid reason;
- **SHOULD NOT**: normally prohibited, but may be permitted for a known and valid reason;
- **MAY**: an optional item;
- **RECOMMENDED** has the same meaning as **SHOULD**;
- **NOT RECOMMENDED** has the same meaning as **SHOULD NOT**.

These words carry requirement meanings only in the normative contexts described above. Their interpretation follows RFC 2119 and RFC 8174.

### 3.2 Data Types and Byte Order

- All multi-byte unsigned integers use **little-endian** encoding unless otherwise specified by the underlying algorithm.
- `uint8`, `uint32le`, and `uint64le` denote an 8-bit unsigned integer, a little-endian 32-bit unsigned integer, and a little-endian 64-bit unsigned integer, respectively.
- `||` denotes direct byte-string concatenation.
- `XOR` denotes bitwise exclusive OR.
- `rotl32(x, n)` denotes a 32-bit rotate left; `rotr32(x, n)` denotes a 32-bit rotate right.
- `rotl8(x, n)` denotes an 8-bit rotate left.
- `a[i..j)` denotes the half-open interval beginning at offset `i` and ending immediately before offset `j`.
- All array offsets start at `0`, and lengths are expressed in bytes.
- SHA-256 uses the byte ordering defined by the SHA-256 standard and is not affected by the container's little-endian convention.

### 3.3 Constants

| Constant | Value | Description |
|---|---:|---|
| `KeySize` | 32 | Master-key and subkey length |
| `SaltSize` | 16 | Random Salt used by HKDF Extract |
| `NonceSize` | 24 | XChaCha20 Nonce |
| `MazeSeedSize` | 16 | Public random MazeWeave seed |
| `FileTypeSize` | 4 | File-type field length |
| `AppDataSize` | 16 | Application-data field length |
| `TagSize` | 32 | HMAC-SHA-256 tag length |
| `HeaderSize` | 96 | Total cleartext-header length |
| `Overhead` | 128 | Fixed number of bytes added relative to the plaintext |
| `MazeTileSize` | 256 | Length of an independent MazeWeave unit |
| `MinMazeRounds` | 2 | Minimum MazeWeave round count |
| `MaxMazeRounds` | 12 | Maximum MazeWeave round count |
| `DefaultMazeRounds` | 6 | Default MazeWeave round count |

## 4. Keys and Random Parameters

### 4.1 Master Key

> **Key security requirement**: The master key MUST be a 32-byte high-entropy random key, not a human-memorable password. A short password MUST NOT be truncated, zero-padded, or repeated and presented as a master key.

Implementations **MUST** generate master keys using a cryptographically secure random-number generator supplied by the operating system or execution environment. Examples include:

- Browsers: `crypto.getRandomValues()`;
- .NET: `RandomNumberGenerator`;
- Other environments: an equivalent operating-system CSPRNG.

Implementations **MUST NOT**:

- Hard-code production master keys outside protocol examples or test material;
- Use an empty key, an all-zero key, or a fixed test key as the default production key;
- Generate master keys directly from ordinary pseudorandom numbers, timestamps, file names, or user IDs;
- Accept a short user password by directly truncating, zero-padding, or repeating it to 32 bytes.

If password support is required, a dedicated password-based key-derivation function such as Argon2id or scrypt **MUST** first be used outside MF2 V2 to generate a high-entropy key. Argon2id or scrypt parameters, salts, and encoding formats are not part of the current MZW2 V2 container specification and MUST NOT be silently inserted into reserved fields.

### 4.2 Per-Encryption Random Parameters

Each normal encryption operation **MUST** independently generate:

- A 16-byte random `Salt`;
- A 24-byte random `Nonce`;
- A 16-byte random `MazeSeed`.

Fixed Salt, Nonce, or MazeSeed values **MAY** be used only in explicit testing, debugging, or deterministic test-vector modes. They MUST NOT be the default behavior for normal production encryption.

Changing the MazeSeed cannot repair risks caused by Salt/Nonce reuse under the same master key. Implementations MUST NOT use MazeWeave to conceal the reuse of standard-kernel parameters.

## 5. Key Derivation

### 5.1 Domain-Separation Strings

The following strings are exact ASCII byte strings. They contain no additional terminating zero unless `\0` is explicitly shown:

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

`MasterKey` is the 32-byte master key, `Salt` is the 16-byte Salt in the header, and `PRK` is the 32-byte intermediate key.

### 5.3 HKDF Expand

The three subkeys are derived independently using HKDF-SHA-256 Expand:

```text
EncryptionKey =
    HKDF-Expand(PRK, "MF2_V2/encryption-key/v1", 32)

AuthenticationKey =
    HKDF-Expand(PRK, "MF2_V2/authentication-key/v1", 32)

MazeKey =
    HKDF-Expand(PRK, "MF2_V2/maze-key/v1", 32)
```

Each subkey has a fixed purpose and **MUST NOT** be used for another purpose. Domain-separation strings MUST NOT be changed within V2.

Intermediate keys and subkeys **SHOULD** be zeroed after use where the implementation permits. However, implementations MUST NOT claim that garbage-collected environments with uncontrolled copying semantics, such as JavaScript, can provide absolutely reliable memory erasure.

## 6. MZW2 Container Format

### 6.1 Overall Layout

```text
MZW2 Header (96 bytes, cleartext)
|| MazeWeave(Ciphertext || Tag)
```

For a plaintext length of `P`:

```text
CiphertextLength = P
InnerBodyLength  = P + 32
PackageLength    = 96 + P + 32
                 = P + 128
```

### 6.2 Header Fields

| Offset | Length | Field | Encoding and requirements |
|---:|---:|---|---|
| 0 | 4 | `Magic` | Fixed ASCII `MZW2`; Hex: `4d5a5732` |
| 4 | 16 | `Salt` | Random Salt |
| 20 | 24 | `Nonce` | Random XChaCha20 Nonce |
| 44 | 16 | `MazeSeed` | Random MazeWeave seed |
| 60 | 4 | `Version` | Fixed `02 00 00 00` |
| 64 | 4 | `FileType` | Application-defined four-byte type |
| 68 | 8 | `PlaintextLength` | `uint64le`; MUST equal the actual plaintext length in bytes |
| 76 | 16 | `AppData` | Application-defined additional data |
| 92 | 1 | `MazeRounds` | Integer in the range 2–12 |
| 93 | 1 | `Flags` | MUST be `00` in V2 |
| 94 | 2 | `Reserved` | MUST be `00 00` in V2 |
| 96 | `P + 32` | `WovenBody` | Woven raw ciphertext and Tag |

### 6.3 Default Metadata

The general-purpose reference implementation uses the following defaults:

```text
FileType = ASCII("SAVE") = 53 41 56 45
AppData  = 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Applications MAY use other values, but the encrypting and decrypting parties MUST agree on their meanings. FileType and AppData have no global registry and SHOULD NOT be interpreted as MIME types.

### 6.4 Strict Parsing Requirements

A decryption implementation **MUST** reject inputs when:

- The total length is less than 128 bytes;
- Magic is not `MZW2`;
- Version is not `02 00 00 00`;
- `PlaintextLength != PackageLength - 128`;
- MazeRounds is outside the range 2–12;
- Flags or Reserved is nonzero;
- The input exceeds the implementation's safe processing capacity.

The file extension **MUST NOT** be used to determine format validity. `.mf2` is only a naming convention; the internal Magic, Version, and successful authentication determine whether a file is acceptable.

## 7. Standard Cryptographic Kernel

### 7.1 XChaCha20 Encryption

XChaCha20 is constructed using HChaCha20 and IETF ChaCha20:

```text
Subkey = HChaCha20(EncryptionKey, Nonce[0..16))
Nonce12 = 00 00 00 00 || Nonce[16..24)
```

The initial ChaCha20 block counter is `1`, and the standard 20-round ChaCha core is used:

```text
Ciphertext = XChaCha20-XOR(
    EncryptionKey,
    Nonce,
    Plaintext,
    InitialCounter = 1
)
```

No padding is added, and the ciphertext length equals the plaintext length. Empty plaintext produces empty ciphertext but still has a complete 32-byte Tag and 128 bytes of package overhead.

The counter is 32 bits wide and starts at 1; therefore, a single message can use at most `2^32 - 1` 64-byte blocks. Implementations **MUST** reject encryption before exceeding the cryptographic algorithm's or their own safe indexing limits and MUST NOT allow the counter to wrap.

### 7.2 HMAC-SHA-256 Authentication

The authentication domain-separation string is:

```text
AUTH_DOMAIN = ASCII("MF2_V2/EtM/v1" || 00)
```

The end of the string contains one actual zero byte.

The Tag is calculated as follows:

```text
Tag = HMAC-SHA-256(
    key = AuthenticationKey,
    data = AUTH_DOMAIN || Header[0..96) || Ciphertext
)
```

The authenticated scope **MUST** include:

- Magic;
- Salt, Nonce, and MazeSeed;
- Version;
- FileType;
- PlaintextLength;
- AppData;
- MazeRounds;
- Flags;
- Reserved;
- The raw Ciphertext before MazeWeave.

MazeWeave does not form a second independent security layer outside the Tag; it only transforms the already authenticated `Ciphertext || Tag`. Because inverse weaving depends on the MazeSeed and MazeRounds in the authenticated header, modification of the woven payload changes the recovered ciphertext or Tag and ultimately fails HMAC verification.

Implementations **SHOULD** use incremental HMAC for the domain, header, and ciphertext to avoid creating an additional full-size concatenated copy of a large file. Use of an incremental interface does not affect the wire format.

### 7.3 Tag Comparison

A decryption implementation **MUST** recompute the Tag and compare the complete computed value with the recovered 32-byte Tag.

- Comparison SHOULD use constant-time or equivalent byte comparison without early exit;
- The length MUST be 32 bytes;
- Any difference MUST be treated as authentication failure;
- Plaintext MUST NOT be returned before the Tag has been checked.

In environments such as JavaScript, constant-time comparison code does not provide an absolute guarantee about underlying JIT execution timing, and implementers SHOULD NOT use it to exaggerate side-channel protection.

## 8. MazeWeave Specification

### 8.1 Role and Security Boundary

MazeWeave is an independent reversible byte-weaving layer that provides custom paths, data rearrangement, and visualization structures. It is not the sole security boundary of MF2 V2.

Implementers **MUST** assume that an attacker can fully understand, reproduce, and reverse MazeWeave. Even under this assumption, the standard kernel MUST still prevent the attacker from forging valid files or recovering plaintext using that ability alone.

The MazeWeave round count changes only the amount of weaving work and structural complexity. It **MUST NOT** be used to claim that “12 rounds” provides a higher cryptographic security level than XChaCha20.

### 8.2 Unit Division

The input is `Ciphertext || Tag`, with a length of at least 32 bytes.

MazeWeave divides the input sequentially into 256-byte Tiles:

```text
Tile 0: Body[0..256)
Tile 1: Body[256..512)
...
```

The final Tile MAY contain 1–256 bytes. TileIndex starts at `0` and is encoded as `uint32le`. Different Tiles generate independent control tapes and do not diffuse data across Tile boundaries.

Core processing pipeline:

```text
// MazeWeave forward: path gates → lane rotation → mirror folding
// MazeUnweave inverse: mirror folding → inverse lane rotation → inverse path gates

for tile in tiles:
    for round = 0 .. MazeRounds - 1:
        PathLayer(tile, tileIndex, round)
        LaneLayer(tile, tileIndex, round)
        MirrorLayer(tile, tileIndex, round)
```

Inverse processing order:

```text
for tile in tiles:
    for round = MazeRounds - 1 .. 0:
        MirrorLayer(tile, tileIndex, round)
        InverseLaneLayer(tile, tileIndex, round)
        InversePathLayer(tile, tileIndex, round)
```

MirrorLayer is self-inverse, so the forward and inverse operations invoke it identically.

### 8.3 Phase Numbers

| Phase | `phase` value |
|---|---:|
| PathLayer | 1 |
| LaneLayer | 2 |
| MirrorLayer | 3 |

Round numbering starts at `0`. Phase is encoded as one byte.

### 8.4 Control-Tape Message

For each Tile, Round, and Phase, compute independently:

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

The domain-separation string ends with one actual zero byte. All fields MUST be concatenated in the order shown, without additional lengths, alignment, or terminating bytes.

### 8.5 xorshift128 Control Tape

Let `D = ControlDigest`, and let `read32le(D, n)` read a little-endian 32-bit integer at offset `n`:

```text
x = read32le(D,  0) XOR read32le(D, 16) XOR 0x6d617a65
y = read32le(D,  4) XOR read32le(D, 20) XOR 0x77656176
z = read32le(D,  8) XOR read32le(D, 24) XOR 0x4d463256
w = read32le(D, 12) XOR read32le(D, 28) XOR 0x32000000

if (x OR y OR z OR w) == 0:
    w = 0x6d617a65
```

Each `next()` call returns one 32-bit control word:

```text
t = x XOR (x << 11)
x = y
y = z
z = w
w = w XOR (w >> 19) XOR t XOR (t >> 8)
return w
```

All operations are constrained to unsigned 32-bit values. High bits overflowing from left shifts are discarded, and right shifts are logical. The control tape provides deterministic control for the reversible construction only; it is not defined as an independent CSPRNG.

### 8.6 Feistel Gate Function

For an input byte `value` and control word `control`:

```text
// 8.6 Feistel gate function
F(value, control):
    z = value XOR (control & 0xff)
    z = (z * 0x5d + ((control >> 8) & 0xff)) mod 256
    z = z XOR rotl8(z, (control >> 16) & 7)
    z = z XOR ((control >> 24) & 0xff)
    return z & 0xff
```

For the bytes `(L, R)` at positions `a` and `b`, one gate operation is defined as:

```text
Gate(L, R, control) = (R, L XOR F(R, control))
```

The forward PathLayer applies the gate twice to each adjacent pair of path positions:

```text
(L, R) = Gate(L, R, control)
(L, R) = Gate(L, R, rotl32(control, 13))
```

The inverse operation restores the pair using the control words in reverse order:

```text
InverseGatePair(L, R, control):
    L, R = R XOR F(L, rotl32(control, 13)), L
    L, R = R XOR F(L, control), L
    return L, R
```

Implementations SHOULD use the fixed vectors to verify byte-assignment order and avoid calculating an old value from a value that has already been updated.

### 8.7 Dynamic Serpentine PathLayer

For a Tile of length `n`:

1. Create a control tape using Phase 1;
2. Starting at offset `0`, divide the Tile into groups of at most four bytes;
3. Read one control word `c` for each group;
4. Generate an in-group reversal and rotational shift from the control word;
5. Concatenate the results of all groups in order to form `path`;
6. After generating the path, read another `n - 1` control words as the adjacent-gate control words.

Single-group generation:

```text
// 8.7 Single-group dynamic path generation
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

Forward gate operations:

```text
for i = 0 .. n - 2:
    ApplyForwardGatePair(path[i], path[i + 1], controls[i])
```

Inverse gate operations:

```text
for i = n - 2 .. 0:
    ApplyInverseGatePair(path[i], path[i + 1], controls[i])
```

When `n < 2`, no gate operation is performed and no gate control words are read.

### 8.8 Four-Lane Rotational LaneLayer

Create a control tape using Phase 2. Lanes are determined by index modulo 4:

```text
Lane 0: 0, 4, 8, 12, ...
Lane 1: 1, 5, 9, 13, ...
Lane 2: 2, 6, 10, 14, ...
Lane 3: 3, 7, 11, 15, ...
```

Process lanes in the order `lane = 0, 1, 2, 3`. If a lane is empty, skip it without reading a control word; otherwise:

```text
// 8.8 Independent four-lane rotational shift
count  = number of elements in this lane
offset = next() mod count
values = ordered copy of this lane before transformation
```

Forward:

```text
data[lane + 4 * ((i + offset) mod count)] = values[i]
```

Inverse:

```text
data[lane + 4 * i] = values[(i + offset) mod count]
```

In the inverse operation, `values` MUST likewise be taken from the lane state immediately before the current inverse LaneLayer operation.

### 8.9 Conditional MirrorLayer Folding

Create a control tape using Phase 3:

```text
// 8.9 Conditional mirror folding (self-inverse)
for i = 0 .. floor(n / 2) - 1:
    if next() & 1 != 0:
        swap(data[i], data[n - 1 - i])
```

The middle byte of an odd-length Tile remains unchanged. This layer is identical in the forward and inverse directions.

## 9. Encryption Procedure

A conforming encryptor **MUST** use the following logic:

```text
Encrypt(MasterKey, Plaintext, Options):
    Validate that MasterKey is 32 bytes long
    Validate that MazeRounds is an integer in 2..12
    Validate that FileType is 4 bytes and AppData is 16 bytes
    Generate, or explicitly accept for testing, Salt, Nonce, and MazeSeed; validate their lengths
    Validate that Plaintext does not exceed algorithm or implementation limits

    Header = MZW2 header, with every reserved byte set to zero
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

Salt, Nonce, and MazeSeed MUST be generated with a secure random-number generator during normal encryption. Only test mode MAY explicitly fix these parameters.

## 10. Decryption and Authentication Procedure

### 10.1 Standard Procedure

```text
Decrypt(MasterKey, Package, OptionalExpectations):
    Validate that MasterKey is 32 bytes long
    Strictly validate Magic, Version, total length, declared length, round count, and reserved fields

    Read Salt, Nonce, MazeSeed, FileType, and AppData from Header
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

    If ActualTag differs from ExpectedTag:
        Return authentication failure without calculating plaintext

    If the caller supplied ExpectedFileType:
        Compare FileType with ExpectedFileType; fail without calculating plaintext on mismatch

    If the caller supplied ExpectedAppData:
        Compare AppData with ExpectedAppData; fail without calculating plaintext on mismatch

    Plaintext = XChaCha20-XOR(
        Keys.EncryptionKey,
        Nonce,
        Ciphertext,
        InitialCounter = 1
    )

    return Plaintext and authenticated metadata
```

### 10.2 Authentication and Metadata-Check Order

> **Authentication-order requirement**: No implementation may calculate, expose, or download candidate plaintext before HMAC verification and expected-metadata checks have succeeded.

The following order is a mandatory security requirement of the protocol:

1. Verify HMAC;
2. Check the expected metadata supplied by the caller;
3. Calculate plaintext last.

Implementations **MUST NOT**:

- Return or download plaintext before authentication;
- Trust unauthenticated metadata to identify a file type early;
- Decrypt into a caller-accessible location first and verify asynchronously afterward;
- Return candidate plaintext “for reference only” when metadata does not match;
- Mistake MazeWeave reversibility for integrity verification.

### 10.3 File-Writing Requirements

A file API **MUST NOT** write plaintext to the destination file until authentication, expected-metadata checks, and decryption have all succeeded.

The recommended procedure is:

```text
Read package → Complete verification and decryption → Write temporary file → Flush and close → Atomically replace destination file
```

Implementations SHOULD avoid leaving a destination plaintext file that appears successful after a failure.

## 11. Error Handling

Implementations MAY distinguish internal error categories, but SHOULD NOT disclose secret information beyond what is necessary to untrusted callers.

| Category | Typical causes | Plaintext return permitted |
|---|---|---:|
| Format error | Invalid Magic, version, length, round count, or reserved fields | No |
| Parameter error | Invalid key length, option length, or input type | No |
| Authentication failure | Wrong key; modified ciphertext or header; Tag mismatch | No |
| Metadata mismatch | Authenticated FileType/AppData differs from caller expectations | No |
| Resource limit | Oversized input, insufficient memory, or platform length limit | No |
| System error | File read/write failure or random-number-generator failure | No |

Production applications MAY display a unified authentication failure such as:

```text
Authentication failed: the key is incorrect, or the file contents, paths, ordering, or length have been modified.
```

Debug logs MUST NOT record master keys, subkeys, complete plaintext, or data that could directly recover those secrets.

## 12. Implementation Requirements

### 12.1 Interoperability Requirements

A compatible implementation **MUST**:

- Use identical domain-separation ASCII strings;
- Use the specified field offsets, lengths, byte order, and counter;
- Calculate HMAC over the complete header and raw ciphertext;
- Include the Tag in MazeWeave;
- Preserve control-tape field order and Round and Phase numbering;
- Apply consistent unsigned 32-bit shift and overflow semantics;
- Pass the fixed test vectors in this document;
- Reject unknown versions and MUST NOT silently downgrade to another protocol.

### 12.2 Performance and Memory

The current reference format is not a constant-memory streaming container. Decryption requires reversing the woven payload, authenticating the complete ciphertext, and then generating plaintext, so memory requirements generally scale with input size.

Implementations **SHOULD**:

- Use incremental HMAC to avoid concatenating the complete authenticated input;
- Reuse ChaCha block workspaces;
- Use in-place Tile transformation and fixed workspaces for MazeWeave;
- Avoid unnecessary heap allocation per 64-byte block, Tile, or round;
- Complete authentication before creating plaintext buffers or writing destination files;
- Set explicit resource limits for untrusted large files.

These optimizations **MUST NOT** change the wire format or processing order.

### 12.3 Browser Implementations

A browser reference implementation SHOULD:

- Perform encryption and decryption in local memory;
- Use `crypto.getRandomValues()`;
- Avoid uploading files, keys, or plaintext;
- Avoid using cookies, localStorage, or cloud storage to retain secrets;
- Avoid creating plaintext downloads after authentication failure;
- Clear stale output when input, keys, or parameters change, preventing users from downloading outdated results;
- Clearly explain the limitations of browser memory erasure and side-channel protection.

A purely frontend implementation does not automatically imply secure key management. Malicious extensions, modified pages, supply-chain scripts, and compromised devices can still obtain secrets.

### 12.4 C#/.NET Implementations

Recommended public naming:

```csharp
using MazeFile;

byte[] key = MF2.GenerateKey();
byte[] package = MF2.Encrypt(plaintext, key);
MF2DecryptedFile result = MF2.Decrypt(package, key);
```

Implementations MAY use `IncrementalHash`, `Span<T>`, `ArrayPool<T>`, and in-place transformations to reduce allocation. These are implementation details, not interoperability requirements.

## 13. Security Considerations

### 13.1 Roles of Salt and Nonce

Salt is used by HKDF Extract so that different packages produce different sets of subkeys. Nonce is used by XChaCha20, whose 192-bit random Nonce is suitable for random generation.

Neither can be replaced by MazeSeed. MazeSeed controls weaving paths only and does not provide randomization for the standard cryptographic kernel.

> **Security requirement**: MazeWeave MUST NOT be used as a fig leaf to conceal reuse of underlying cryptographic parameters, such as a Nonce collision. Changing maze paths does not alter a security event that has already occurred.

### 13.2 Encrypt-then-MAC

MF2 V2 encrypts before authenticating and authenticates before decrypting. Implementers MUST NOT change this to “decrypt first, then compare the Tag,” and MUST NOT authenticate only the ciphertext while omitting the header.

### 13.3 Metadata Is Not an Access-Control System

FileType and AppData are authenticated and can prevent a valid package from being mistakenly used in an incompatible application context, but they do not constitute a user identity, permission, or authorization system.

### 13.4 Anti-Rollback Limitations

HMAC can determine whether a file has been modified, but it cannot distinguish the “latest valid file” from a “previously valid file.” If anti-rollback protection is required, introduce a trusted external counter, server-side state, secure hardware, or another monotonic state mechanism.

### 13.5 Visualization Limitations

Path graphs, animations, avalanche effects, and reversible processes MAY be used to understand and demonstrate MazeWeave, but MUST NOT be used as evidence of security. Visualization does not change the underlying security boundary.

## 14. Test Vectors

### 14.1 Complete MZW2 Package Vector

Test input:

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

The plaintext is 14 bytes long, and the output package is 142 bytes long.

Complete output Hex:

```text
4d5a5732000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f1011121314151617a0a1a2a3a4a5a6a7a8a9aaabacadaeaf02000000534156450e00000000000000000000000000000000000000000000000600000049bcf1f80bbc48b9c56dd14dff25eaa8d3d1cd204d08094398c12433671dd71961b67b1da909c46899d55431d578
```

Implementations SHOULD verify all of the following:

- Forward encryption exactly equals the output above, byte for byte;
- Decrypting the output above recovers the original plaintext;
- Changing any bit in the header or in data related to the ciphertext or Tag causes rejection;
- Authentication fails when a different master key is used;
- No plaintext is returned when expected FileType or AppData does not match.

### 14.2 Independent MazeWeave Vector

The 80-byte input is:

```text
for i = 0 .. 79:
    Input[i] = (i * 37 + 11) mod 256
```

Parameters:

```text
MazeKey    = 000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f
MazeSeed   = a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
MazeRounds = 6
```

Output Hex:

```text
7dc558eb59e33a79aad5160fe9d08322fa8052def20724e2e6766be07b3fedd71d26f9477f4bc3456e2a627d01ff0456c90d869c75f1d516b86c8b5eee4bc29f9eececa03571d394bdee22684616b53e
```

Applying MazeUnweave to this output MUST recover the original 80-byte input.

### 14.3 Recommended Conformance Test Matrix

A compatible implementation SHOULD cover at least:

| Category | Suggested inputs |
|---|---|
| Empty and short inputs | 0, 1, 2, 3, 4, 5 bytes |
| Block boundaries | 31, 32, 33, 63, 64, 65 bytes |
| Near the header | 95, 96, 97, 127, 128, 129 bytes |
| Tile boundaries | 223, 224, 225, 255, 256, 257 bytes |
| Multiple Tiles | 511, 512, 513, 4096 bytes |
| Round counts | 2, 3, 6, 11, 12 |
| Invalid round counts | Negative numbers, 0, 1, 13, non-integers |
| Invalid formats | Incorrect Magic, Version, Flags, Reserved, or declared length |
| Tampering | Header, every Tile, Tag, truncation, appending, and block reordering |
| Keys | Wrong key, short key, long key, empty key |
| Metadata | Matching and mismatching FileType/AppData |
| Random interoperability | Bidirectional encryption and decryption between implementations in different languages |

## 15. Compatibility and Versioning Policy

### 15.1 Immutable Content within V2

The following MUST NOT change within MZW2 V2:

- Magic and Version;
- Field offsets and lengths;
- HKDF, HMAC, and MazeWeave domain-separation strings;
- XChaCha20 Nonce splitting and initial counter;
- HMAC coverage;
- MazeWeave control tape, paths, gates, lanes, and mirror algorithm;
- Fixed test vectors.

Any change that alters wire-byte interpretation or compatibility MUST use a new protocol version and, where necessary, new Magic, Version, and domain-separation strings.

### 15.2 Extension Compatibility

If an old file contains valid `MZW2` V2 data and is named `.mzw2` only for historical reasons, renaming it to `.mf2` is sufficient for continued use; re-encryption is unnecessary.

An old-standard `MZF2` file or a file in another format does not become compatible merely because it is renamed to `.mf2`. Implementations MUST determine validity from the file header and authentication result, not from the suffix.

### 15.3 Unknown Versions

Implementations MUST reject unknown Magic or Version values. They MUST NOT attempt to interpret an unknown format automatically as V1, V2, or the “closest version.”

## 16. Conformance Checklist

Before claiming MF2 V2 compatibility, implementers SHOULD confirm each item:

- [ ] The master key is exactly 32 bytes, and production keys come from a CSPRNG;
- [ ] Normal encryption uses random Salt, Nonce, and MazeSeed;
- [ ] HKDF Extract and Expand use exactly the correct input ordering;
- [ ] XChaCha20 uses a 24-byte Nonce, HChaCha20, and initial counter 1;
- [ ] HMAC covers the complete 96-byte header and raw ciphertext;
- [ ] The Tag follows the raw ciphertext, and both enter MazeWeave together;
- [ ] MazeWeave Tile, Round, Phase, and control-tape behavior is identical;
- [ ] Decryption verifies HMAC first, checks expected metadata second, and calculates plaintext last;
- [ ] Neither authentication failure nor metadata mismatch returns plaintext;
- [ ] The file API does not write destination plaintext before complete success;
- [ ] Invalid versions, lengths, round counts, and nonzero reserved fields are strictly rejected;
- [ ] The complete package fixed vector passes byte for byte;
- [ ] The independent MazeWeave fixed vector passes byte for byte;
- [ ] Bidirectional randomized interoperability testing has been completed with at least one implementation in another language;
- [ ] MazeWeave, test vectors, and avalanche behavior have not been promoted as security proofs;
- [ ] The protocol has not been represented as having passed an independent third-party audit.

## 17. References

The following materials aid understanding of the standard components and normative terminology. The MZW2 container and MazeWeave themselves are defined by this document:

1. RFC 2119: Key words for use in RFCs to Indicate Requirement Levels;
2. RFC 8174: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words;
3. RFC 2104: HMAC: Keyed-Hashing for Message Authentication;
4. RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF);
5. RFC 8439: ChaCha20 and Poly1305 for IETF Protocols;
6. FIPS PUB 180-4: Secure Hash Standard (SHS);
7. Public design material for the HChaCha20 and XChaCha20 constructions.

## 18. Document Change Log

### 1.0.2 — 2026-12-04

- Removed all Emoji and adopted formal specification wording throughout;
- Retained keyword emphasis, security-requirement blockquotes, the table of contents, and pseudocode comments;
- Adjusted document style only, without changing protocol content.

### 1.0.1 — 2026-12-04

- Added a clickable table of contents and a MazeWeave core-pipeline overview;
- Standardized emphasis for normative keywords and critical security requirements;
- Added numbered comments to the Feistel-gate, dynamic-path, lane-rotation, and mirror-folding pseudocode;
- Strengthened security warnings concerning Nonce reuse and MazeSeed misuse;
- Adjusted document wording and formatting only, without changing any protocol bytes, algorithms, or test vectors.

### 1.0.0 — 2026-12-04

- Created the first complete, independent MF2 V2 protocol specification;
- Defined the disclaimer, security boundaries, and non-goals;
- Fixed the MZW2 header, key derivation, authentication, and MazeWeave details;
- Added strict decryption order, file-writing requirements, and error categories;
- Included the complete 142-byte package vector and independent MazeWeave vector;
- Defined compatibility rules for `.mf2`, legacy `.mzw2`, and unknown versions.

---

**End of document.**
