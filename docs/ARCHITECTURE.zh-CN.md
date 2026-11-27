# 架构说明

## 1. 输入与产出

| 方向 | 内容 |
| --- | --- |
| 输入 | contentKey（452 字节内容密钥，或 468 字节预取形式） |
| 输入 | 源设备身份：`device_id`（8..80 字节）、`key1_salt`（8 字节，KEY1 SHA-1 输入的第 17..24 字节；在 libCoreLSKD.so 中是构建期常量）；可选证书载荷（20 字节） |
| 输入 | Classic 轨：`sinf2.der`（`04 10` IV 块 + `05000002` 载荷块） |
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
| `rinha/cli.py` | 命令行接口（`extract` / `prefetch` / `decrypt` / `classic key`） |
| `rinha/classic/` | Classic 轨密钥推导：`audio.py`（音频轨）、`video.py`（d98 代数闭环）、`video_vm.py`（字节码 VM）、`vm_gen.py`（音频核心的直写 Python，248 个基本块，默认路径）、`vm_bc.py`（101 处理器的字节码级解释器，可选）、`vm.py`（内存模型与 x86 解释器，作对照）、`text.py` + `vm3_gen.py`（字幕轨 VM #3 的直线核）、`decode.py`（RK88 解码）、`dispatch.py`（subPlaybackDispatch 批量推导）、`tracks.py`（统一入口） |
| `rinha/data/tables.zlib` | 整数核使用的压缩查找表 |
| `rinha/data/r5_*` | 音频 VM 的 x86 指令 IR、数据镜像与寄存器初值 |
| `rinha/data/r54_*` | 视频 VM 的字节码、两段 rodata 与寄存器初值 |
| `tools/decrypt.py` | 独立的 fMP4 样本解密脚本，不参与包导入 |
| `tools/decrypt_classic.py` | 独立的 Classic 轨解密脚本，不参与包导入 |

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

## 6. Classic（sinf/sinf2）轨

Classic 轨不经过 contentKey，密钥直接由曲目元数据里的 `sinf2.der` 推出。音频、
视频与字幕三条路径互不相干，都由 `rinha.classic.tracks.derive_track_key_iv()` 统一暴露。

### 6.1 音频轨：整机 x86 模拟

`rinha.classic.audio` 把共享库里那段 200289 步的整机例程搬到 Python 里跑：

1. `parse_sinf2()` 取出 `04 10` 的 16 字节 IV、`05000002` 块偏移 +16 的 16 字节
   种子，以及 +32 起的 320 字节载荷；
2. `vm_gen.BLOCKS` 按基本块执行 `rinha/classic/vm_gen.py` 里的直写 Python（247 块），内存
   模型覆盖 vreg 数组、栈帧、40 个 slot、堆和四段镜像；
3. 在 `rip == 0x5679C7` 处截获写入 RK 数组的那条指令，攒够 88 个字即停；
4. `decode.decode_rk88()` 把这 88 个字还原成 AES-128 密钥。

### 6.2 RK88 解码

88 个字是 22 组 × 4 字的双副本结构。解码不靠模板，靠结构约束：

1. 找出 11 对“四个分量异或差完全相同”的组，得到 11 个常量差；
2. 在代表组里找 `g[b][j] ^ g[b][j-1] ^ g[a][j]` 三处一致的边，串成 9 轮链；
3. 剩下两组即 R0/R10，两种顺序都试；
4. 用 R1 与 R0 的差解出 DK[0]，再要求 44 字密钥调度完全自洽、11 轮掩码一致。

逐字节的 8×8 GF(2) 矩阵 `M_INV` 有静态常量，也可用 `extract_minv_from_so()`
从 `.so` 的 rodata 现场重建。

### 6.3 视频轨：d98 代数闭环

1. `video_vm.run_vm()` 跑自定义字节码 VM（13500 条指令，`r54_*` 三张表），把
   sinf2 载荷压成 320 字节 `d98`；
2. `d98` 的 80 个字按 `d98_pair_indices()` 两两异或、字节反转、异或 `G_MASK`，
   得到 44 个字 `X`；
3. 未知量是逐字节统一的 8×8 矩阵 `E_file`。用 AES 密钥调度在 R0→R1 与 R9→R10
   两处的 192 个齐次方程做 GF(2) 高斯消元，零空间维数为 1；
4. 枚举候选，只接受 44 字调度自洽的那一个，于是 `E_file` 与 AES-128 密钥同时确定；
5. 反向套用 `M_INV`、`M_ROUND`、`PAIR_XOR` 即得完整 88 字 RK88 表。

`d98` 的上游缓冲 `d80` 是与样本无关的固定 384 字节常量，四个不同 sinf2 样本都
得到逐字节一致的 320 字节 `d98`。

### 6.4 字幕轨（clcp / TT=0x23）：VM #3 直线核

`rinha.classic.text` 与 `rinha.classic.vm3_gen` 对应第三套独立 VM（字幕轨，`TT=0x23`）：

1. `parse_sinf2()` 提取最后一处 `04 10` 作为 16 字节 IV，并从 `05000002` 块（校验类型 `0x23`）取出 16 字节种子与 320 字节载荷；
2. 参数化 `vm.VM` 加载 7845 词 `vreg` 初值（`r6_text_vm_vreginit.bin`）、三段静态 rodata（`0x10bca0` 字节码表、`0x148680` 跳转表段、`0x267f80` 查找表）以及 64 位全局掩码 `0x7110a8 = 0x9feda765924170e1`；
3. 按基本块执行 `vm3_gen.BLOCKS`（302 块），在 `0x572018` 处捕获 88 个掩码后的轮密钥字，至 `0x5733a8`（`ecx == 0x5c444bc6`）终止；
4. `decode.decode_rk88(rk88, M_INV_KR6_TEXT)`（或 `decode_rk88_text()`）按字幕轨专属 4×(8×8) GF(2) 矩阵还原 16 字节 AES-128 密钥。

字幕轨 `clcp` 样本的解密规则为：对每个样本的前 `(len // 16) * 16` 字节独立做 AES-128-CBC 解密，尾部不足 16 字节的残块以及总长小于 16 字节的样本保持明文。

### 6.5 IV 的取法

`tracks.iv_from_sinf2()` 取 sinf2 里**最后一处** `04 10` OCTET STRING，因为嵌套
结构可能让前面出现误命中。音频 VM 自身用的是第一处 `04 10` 之后的 16 字节种子；
当 sinf2 只含一处 `04 10` 时两者相同。

## 7. 失败与降级语义

| 情况 | 行为 |
| --- | --- |
| 缺少设备身份 | 抛 `IdentityError`，不降级、不猜测 |
| contentKey 魔数或长度不符 | 抛 `ContentKeyError` |
| 三段解包后结构校验不过 | 抛 `UnwrapError`（`--no-strict` 可跳过校验） |
| 468 字节预取形式的解包失败 | 返回预取常量，`verified=False`，并在 stderr 打印降级提示 |

最后一条是唯一的内置降级路径，用于把预取分段当作普通曲目输入时的容错；它不会
掩盖设备身份错误，也不会改写输入数据。

## 8. 依赖与兼容性

- 运行期只用标准库：`hashlib`、`struct`、`argparse`、`json`、`zlib`、`os`、`sys`。
- `aes.py` 是自带实现，不依赖 `cryptography` 或 `pycryptodome`。
- 支持 Python 3.9 及更新版本；包内不使用 3.10+ 才有的语法。