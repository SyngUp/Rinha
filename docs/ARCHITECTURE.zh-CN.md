# 架构说明

## 1. 输入与产出

| 方向 | 内容 |
| --- | --- |
| 输入 | contentKey（452 字节内容密钥，或 468 字节预取形式） |
| 输入 | 源设备身份：`device_id`（8..80 字节）、`key1_salt`（8 字节，KEY1 SHA-1 输入的第 17..24 字节；在 libCoreLSKD.so 中是构建期常量）；可选证书载荷（20 字节） |
| 产出 | 16 字节 AES-128 密钥、16 字节 IV、`skd://` key URI、选择子 `sel`、是否通过校验 |

## 2. 模块划分

| 模块 | 职责 |
| --- | --- |
| `rinha/contentkey.py` | 解析 contentKey：bytes / base64 / hex / JSON / 文件 / stdin；校验魔数 `00 05` 与长度（452、468） |
| `rinha/prf.py` | 两阶段 PRF：`device_id` -> `tail1_raw`(20 B) -> `tail1`(18 B) |
| `rinha/unwrap.py` | `DeviceIdentity` 校验、KEY1 派生、三段 AES-128-CBC 解包、TLV 校验 |
| `rinha/kernel.py` | 整数核：90 字节解包材料 -> 4 个字 + 选择子 |
| `rinha/constants.py` | 固定常量、预取常量，以及 8 x 256 字节的选择子映射表 `FINAL_LUT` |
| `rinha/aes.py` | 纯 Python AES-128：单块加密与 CBC 解密 |
| `rinha/extract.py` | 流程编排，产出 `KeyResult` |
| `rinha/cli.py` | 命令行接口（`extract` / `prefetch` / `decrypt`） |
| `rinha/data/tables.zlib` | 整数核使用的压缩查找表 |
| `tools/decrypt.py` | 独立的 fMP4 样本解密脚本，不参与包导入 |

## 3. 数据流

### 3.1 解析 contentKey

`ContentKey.parse()` 接受多种输入形式，最终得到原始字节，并校验：

- 前两字节为 `00 05`；
- 总长度为 452（内容密钥）或 468（预取形式）。

### 3.2 派生 KEY1

```text
KEY1 = SHA1(SEC16 || key1_salt || SHA1(tail1 || cert_part2))[:16]
```

其中 `SEC16` 是 16 字节固定常量，`tail1` 来自下一节的 PRF，`cert_part2` 默认取
`DEFAULT_CERT_OID_PART2`（通用客户端证书载荷，不是按设备或按账号生成的值），
也可以用 `--cert` 从叶证书里解析，或用 `--cert-oid` 直接给出。

### 3.3 两阶段 PRF

`prf.py` 把设备串展开成 20 字节 `tail1_raw`，再逐字节加 `0xC0` 得到 18 字节
`tail1`。两阶段共享同一套 ARX 网络：

1. 阶段一的输出长度为 `80 + (5 - sum(inp[i % n] for i in range(n + 355))) % 121`，阶段二固定 20 字节；
2. 328 字节状态初始化后跑 1312 步混合：

```text
A[i] = inp[i % n]                                  (i = 0..327)
for t in range(1312):
    i = t % 328
    A[i] = ((A[i] ^ rol8(A[(i-13)%328], 3))
            + rol8(A[(i-57)%328], 5)
            - rol8(A[(i-155)%328], 7)) & 0xFF
```

3. 用静态表 `B1_INIT` / `RO1`（阶段一）、`B2_INIT` / `RO2`（阶段二）做 A/B/C 三段混合；
4. 折叠成输出后接 256 步 ARX 旋转折叠；
5. 输出掩码：阶段一异或 `0x35`，阶段二为 `(raw + 0x40) & 0xFF`。

### 3.4 三段解包

解包对象是 contentKey 尾部 48 字节的封装体，用三段 AES-128-CBC 依次剥离：

| 步骤 | 密钥 | IV | 处理的字节段 |
| --- | --- | --- | --- |
| 1 | KEY1 | `IV1` | 全部 48 字节 |
| 2 | 第 1 段解密结果的最后 16 字节 | `IV2A` | 第 1 段结果的前 16 字节 |
| 3 | 第 2 段解密结果 | `IV2B` | 第 1 段结果的中间 16 字节 |

拼接结果是 48 字节明文，其中：

- `plain[0x20:0x23] == 05 00 17` 等固定字段用于结构校验；
- `iv = plain[0x3D:0x4D]`；
- `mat16 = key3 XOR C_MAT`；
- `mat16_67` 与 `b1` 由 `K16` / `K64` / `K1` 反掩码得到。

`--no-strict` 只跳过上述结构校验，不会跳过解密本身；校验失败时抛 `UnwrapError`。

### 3.5 整数核

`kernel.derive_aes_key()` 消费 90 字节解包材料，按固定整数路径得到 4 个 32 位字
和一个选择子：

```text
material (90 B) -> derive_raw_key_words() -> (sel, w0, w1, w2, w3)
key[i] = FINAL_LUT[sel][byte_i]   (i = 0..15)
```

`FINAL_LUT` 有 8 个 256 字节条目，对应 8 种选择子。核的实现是直线整数代码，
不依赖外部数据文件之外的状态；它在导入时解压 `rinha/data/tables.zlib`，并按内部
页表索引取表。

## 4. 查找表文件

`rinha/data/tables.zlib` 是 zlib 压缩的自描述容器：

- 头部魔数 `RNHTBL01`；
- 共 9 段，每段记录长度与内容；
- 解压后由核在模块加载时读取，之后只读使用。

## 5. 结果对象

`extract()` 返回 `KeyResult`：

| 字段 | 含义 |
| --- | --- |
| `key` / `key_hex` | 16 字节 AES-128 密钥及其十六进制表示 |
| `iv` / `iv_hex` | 16 字节 CBC IV 及其十六进制表示 |
| `kind` | `content`（452 字节输入）或 `prefetch`（468 字节输入） |
| `skd_uri` | key URI，形如 `skd://itunes.apple.com/<id>/<track>` |
| `sel` | 整数核返回的选择子，`prefetch` 结果为 `None` |
| `variant` | contentKey 的封装变体标记 |
| `verified` | 是否通过解包与结构校验 |

## 6. 失败与降级语义

| 情况 | 行为 |
| --- | --- |
| 缺少设备身份 | 抛 `IdentityError`，不降级、不猜测 |
| contentKey 魔数或长度不符 | 抛 `ContentKeyError` |
| 三段解包后结构校验不过 | 抛 `UnwrapError`（`--no-strict` 可跳过校验） |
| 468 字节预取形式的解包失败 | 返回预取常量，`verified=False`，并在 stderr 打印降级提示 |

最后一条是唯一的内置降级路径，用于把预取分段当作普通曲目输入时的容错；它不会
掩盖设备身份错误，也不会改写输入数据。

## 7. 依赖与兼容性

- 运行期只用标准库：`hashlib`、`struct`、`argparse`、`json`、`zlib`、`os`、`sys`。
- `aes.py` 是自带实现，不依赖 `cryptography` 或 `pycryptodome`。
- 支持 Python 3.9 及更新版本；包内不使用 3.10+ 才有的语法。