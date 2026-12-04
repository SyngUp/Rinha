# rinha 架构说明

本文说明 rinha 的内部结构、数据流与各推导阶段，面向需要阅读或修改实现的读者。
只描述算法与模块边界，不含任何设备指纹或凭据。

## 1. 总览

输入有两类：

- **contentKey**：452 字节（常规）或 468 字节（预取/扩展）的容器，按设备的
  identity 加密封装，内部包含曲目 AES-128-CBC 的 IV 与推导密钥所需的材料。
- **sinf2.der**：Classic 老轨的元数据，含逐轨的包装盒与 IV。

两者各自导出同一组结果：16 字节 AES-128 密钥 + 16 字节 CBC IV。rinha 只做
密钥推导，不解密媒体。

导出接口：

```python
from rinha import extract                        # contentKey -> KeyResult
from rinha.classic import derive_track_key_iv   # sinf2 -> (key, iv, steps)
```

## 2. 模块划分

| 模块 | 职责 |
| --- | --- |
| `rinha/contentkey.py` | 容器解析与长度、魔数校验 |
| `rinha/prf.py` | 两段 ARX 伪随机函数，设备串到 tail1 |
| `rinha/unwrap.py` | 设备身份、KEY1 派生、三段 CBC 解包、90 字节材料 |
| `rinha/kernel.py` | 整数核，90 字节材料到选择子与 16 字节密钥 |
| `rinha/constants.py` | 静态常量、8x256 最终映射表、预取 key/IV |
| `rinha/data/tables.zlib` | 整数核使用的打包查找表 |
| `rinha/aes.py` | 纯标准库 AES-128（CBC 解密、密钥调度） |
| `rinha/extract.py` | 顶层编排、结果对象与回退规则 |
| `rinha/cli.py` | 命令行入口 |
| `rinha/classic/*` | Classic 轨推导（见第 9 节） |
| `tools/*.py` | 不随包安装的辅助脚本 |

## 3. contentKey 容器

```text
offset 0   : 00 05            魔数
offset 2   : 体长度（大端）    448 或 464
offset 4   : 体               CBC 密文
```

- 常规形式总长 452 字节，体 448；扩展形式总长 468 字节，体 464。
- 偏移 2..3 声明的体长度必须等于 `len(raw) - 4`，否则抛 `ContentKeyError`。
- 变体名 `compact` / `extended` 只描述长度：扩展形式既用于预取占位符，也用于
  普通逐曲密钥，**不能**单独用来判断密钥身份。

## 4. 设备身份与 tail1

`DeviceIdentity` 有两个字段：

| 字段 | 来源 | 约束 |
| --- | --- | --- |
| `device_id` | 设备的 `device_infos[8]` 串 | 8..80 字节，ASCII |
| `cert_part2` | 客户端证书扩展 1.2.840.113635.100.6.13.1.3 载荷的 `[1:21]` | 20 字节 |

`device_id` 缺失时直接抛 `IdentityError`，不做任何内置回退；`cert_part2` 缺省取
`constants.DEFAULT_CERT_OID_PART2`（客户端证书的固定载荷，非按设备或账号变化）。

`prf.derive_tail1` 是两段共享同一 ARX 网络的伪随机函数：

1. 阶段一输出长度 `N = 80 + (5 - sum(inp[i % n] for i in range(n + 355))) % 121`，
   阶段二固定输出 20 字节。
2. 状态 `A[328]` 初始化 `A[i] = inp[i % n]`，然后跑 1312 步：

   ```text
   A[i] = ((A[i] ^ rol8(A[(i-13)%328], 3))
           + rol8(A[(i-57)%328], 5)
           - rol8(A[(i-155)%328], 7)) & 0xFF
   ```

3. 阶段一用静态表 `B1_INIT` / `RO1`，阶段二用 `B2_INIT` / `RO2`，在同一状态上
   做 64 加 64 字节的合并轮。
4. 把 `A`、`B`、`C` 折叠成 `O[N]`，再做 256 步 ARX 旋转折叠。
5. 输出掩码：阶段一取 `^ 0x35`，阶段二取 `(raw + 0x40) & 0xFF`。

得到 20 字节 `tail1_raw` 后取前 18 字节，逐字节做 `(b + 0xC0) & 0xFF` 即 `tail1`。

## 5. KEY1 派生

```text
KEY1 = SHA1(SEC16 || KEY1_SALT || SHA1(tail1 || cert_part2))[:16]
```

`SEC16` 是 16 字节静态常量；`KEY1_SALT` 是 8 字节静态常量，在客户端里属于构建期
常量，因此 rinha 不把它暴露成参数。`--key1` 可以整段跳过这一步，直接给出
16 字节 KEY1。

## 6. 三段解包

设体为 `body = raw[4:]`：

```text
stage1 = CBC_decrypt(KEY1, IV1,  body)            # 全 448 或 464 字节
KEY2   = stage1[-16:]
KEY3   = CBC_decrypt(KEY2, IV2A, stage1[:16])     # 只处理首块
plain  = CBC_decrypt(KEY3, IV2B, stage1[16:-16])  # 中间部分
```

第一段整段解开；第二段用第一段末尾 16 字节当密钥、只解首块，得到 `KEY3`；第三段
用 `KEY3` 解中间部分，最后 16 字节只是 `KEY2` 的来源，不参与解密。

### 6.1 结构校验

`strict=True` 时校验三处 TLV 标记：

| 偏移 | 期望值 | 含义 |
| --- | --- | --- |
| `0x20` | `05 00 17` | 类型与长度标记 |
| `0x3A` | `06 00 10` | IV 段头 |
| `0x4D` | `11 00 33` | 后续段头 |

任一不符抛 `UnwrapError`，提示设备身份与 contentKey 不匹配。`--no-strict` 关闭
该校验。

### 6.2 提取的中间量

| 表达式 | 长度 | 用途 |
| --- | --- | --- |
| `plain[0x3D:0x4D]` | 16 | 曲目 CBC IV |
| `KEY3 ^ C_MAT` | 16 | `mat16` |
| `unmask(plain[0x50:0x80], K16) + unmask(plain[0x80:0x83], K64)` | 51 | `mat16_67` |
| `unmask(plain[0x23:0x3A], K1)` | 23 | `b1` |

`unmask(a, mask)` 定义为 `(a ^ 0x01) ^ mask`。三段拼起来正好 16 + 51 + 23 = 90
字节，即整数核的输入。

## 7. 整数核

`kernel.derive_raw_key_words` 接收这 90 字节，按线性地址把内部表分区，执行一段
直写的整数代码，返回 `(sel, (w0, w1, w2, w3))`；`derive_aes_key` 再用 `sel` 选表：

```text
key[i] = FINAL_LUT[sel][byte_i]        i = 0..15
```

`FINAL_LUT` 是 8 张 256 字节表的预合并结果，直接写在 `constants.py` 里，省掉运行
期的重建。

查表数据打包在 `rinha/data/tables.zlib`：zlib 压缩，解压后前 8 字节为魔数
`RNHTBL01`，随后 9 个 little-endian uint32 给出 9 段长度，段落依次为：

| 段 | 内容 | 尺寸 |
| --- | --- | --- |
| 0 | 只读区 `ro` | 64 KiB |
| 1 | 只读区 `ro2` | 128 KiB |
| 2 | `ta` 初值 | 0x1188 |
| 3 | `TA_L08`，8 份 | 每份 4488 字节 |
| 4 | `TA_MID`，8 份 | 每份 4488 字节 |
| 5 | `TB_MID`，8 份 | 每份 53948 字节 |
| 6 | `TA_FIN`，8 份 | 每份 4488 字节 |
| 7 | `TB_FIN`，8 份 | 每份 53948 字节 |
| 8 | 12 个附加页 | 每页 4096 字节 |

读内存按线性地址分发：`0x7FFFBF55F000` 起为 `ta`，`0x7FFFBF5A5000` 起为 `tb`，
`0x7FFFBDFF0000` 为 `ro`，`0x7FFFBE110000` 为 `ro2`，其余落在这 12 个附加页内。
表在首次使用时解压并缓存在模块级变量，也可显式传入另一份文件。

## 8. 顶层编排与回退

`extract()` 的顺序是：解析容器，确定 KEY1（身份推导或 `--key1`），三段解包，
按 URI 判定身份，整数核求密钥。

- 载荷里的 key URI 若是预取占位符（形如 `.../p000000000/s1/e1`），标
  `kind="prefetch"`，否则标 `kind="content"`。
- 468 字节形式解包失败时回退到内置预取常量，`verified=False`，并在 stderr 打印
  警告：这种形式本就可能是预取占位符，身份不匹配属于预期。
- 452 字节形式解包失败不回退，直接抛异常。

`KeyResult` 是冻结 dataclass，字段为 `key`、`iv`、`kind`、`skd_uri`、`sel`、
`variant`、`verified`，另有 `key_hex` / `iv_hex` 属性与 `to_dict()`。`sel` 只在
整数核给出选择子时有值，预取结果为 `None`。

## 9. Classic 轨

Classic 轨不带 contentKey，只有 `sinf2.der`。公共入口在 `rinha.classic.tracks`：
按轨道类型分派到对应模块，IV 统一取 `sinf2` 里**最后**一处 `04 10` 块的 16 字节
明文——嵌套盒会偶然出现多处匹配，只有最后一个是真正的 IV。

```python
def iv_from_sinf2(sinf2_bytes: bytes) -> bytes      # 最后一个 04 10 的明文
def derive_track_key_iv(sinf2_bytes, track)         # -> (key, iv, steps)
```

`classic/__init__.py` 按需惰性导入：音频路径要拉 2.4 MB 指令 IR 与 833 KB 数据
镜像，字幕路径要拉 VM#3 的表，所以直接 `import rinha.classic` 保持廉价。

### 9.1 音频

数据：`r2_audio_vm_vreginit.bin`、`r5_vm_ir.json`、`r5_dataimg.bin` 与同名 json。

流程：取 `sinf2` 里 `05 00 00 02` 块，整机级 x86 模拟（指令预翻译成 IR，
`vm_bc.py` 是字节码执行器，`vm_gen.py` 是 247 个基本块的直写核），在
`rip == 0x5679C7` 处截获 88 个 RK 字，再交给 `decode.derive_rk88` 还原密钥。

### 9.2 RK88 解码

`classic/decode.py` 把 88 个 32 位 RK 字还原成 16 字节密钥：对每个输出字节，用
四张逆向表 `M_INV` 分别处理该字的四个字节位（`>>24`、`>>16`、`>>8`、`& 0xff`），
再按固定顺序组合。字幕轨另用 `M_INV_KR6_TEXT`，音频与视频用默认表集。

### 9.3 视频

流程：`sinf2` 驱动 13500 条字节码指令（`r54_vm_insns.bin` 与两份只读表），
`vm_bc.py` 执行出 320 字节 `d98`，再对 `d98` 做 GF(2) 消元、逐字节解出 8x8
矩阵，用矩阵从 AES 密钥调度反解 round key，最终得到 AES-128 密钥。

### 9.4 字幕

流程：`sinf2` 驱动生成式 VM#3 的直写核（`vm3_gen.py`，302 个基本块，入口
`0x56D33C`，覆盖 `0x56D33C..0x5734C0`），在 `0x572018` 截获 88 个 RK 字，执行到
`0x5733A8` 且 `rcx == 0x5C444BC6` 作为终止条件，最后用 `M_INV_KR6_TEXT` 还原密钥。

静态表来自 `r6_text_vm_vreginit.bin` 与 `r6_text_vm_ro_10bca0.bin`、
`r6_text_vm_ro_148680.bin`、`r6_text_vm_ro_267f80.bin`。

### 9.5 dispatch plist

`classic/dispatch.py` 处理 `subPlaybackDispatch` 文档（XML 或二进制 plist）：
`songList[].assets[].sinfs[]` 每一项带 `id`（1 视频、2 音频、3 字幕）与该轨的
`sinf2`，一次解析即可给出全部轨道密钥。实现不接触媒体，只复用 `classic.tracks`
的同一条推导路径；CLI 的 `-j/--jobs` 在进程池里并行这些条目。

## 10. 依赖与兼容

- 运行时只用 Python 标准库：`hashlib`、`zlib`、`struct`、`plistlib`、`argparse`、
  `json`、`os`。不加载动态库、不起外部进程、不联网。
- 目标版本 Python 3.9 及以上；模块统一使用 `from __future__ import annotations`
  保持 3.9 兼容。
- 纯 Python 性能足够交互使用：Classic 单轨音频与字幕在秒级，视频稍慢，批量
  dispatch 用多进程弥补。

