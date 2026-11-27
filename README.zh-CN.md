# rinha

从曲目的 `contentKey` 与签发该密钥的设备身份，推导出曲目使用的 AES-128-CBC
密钥与 IV。

- 纯 Python，无第三方依赖，不访问网络，不调用外部进程（可选的 `tools/decrypt*.py`
  辅助脚本是唯一例外）。
- 需要 Python 3.9 或更新版本。
- 采用 MIT 许可。

## 安装

```bash
python3 -m pip install .
```

## 用法

```bash
rinha prefetch                       # 预取（P000000000）分段使用的 key/IV
rinha extract <contentKey> -d <device_id> -a <key1_salt>
rinha extract <contentKey> -d <device_id> -a <key1_salt> --json
rinha decrypt in.bin out.bin -k <contentKey> -d <device_id> -a <key1_salt>
rinha decrypt in.bin out.bin --prefetch
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
```

`<contentKey>` 支持文件路径、base64 或十六进制字符串、JSON 文件，以及用 `-` 表示
标准输入。设备身份没有内置默认值：`-d` 与 `-a` 描述签发该密钥的设备，缺失时命令
以 `IdentityError` 失败。`--cert` 接收客户端证书并从中取出 20 字节载荷，
`--cert-oid` 直接给该载荷，`--key1` 在已知中间密钥时跳过身份派生。

`rinha extract` 的典型输出：

```text
kind    : content
key     : <32 位十六进制>
iv      : <32 位十六进制>
variant : compact
verified: True
skd_uri : skd://itunes.apple.com/<商店 id>/<曲目>
sel     : 5
```

## Python 调用

```python
from rinha import extract

res = extract(blob, device_id=device_id, key1_salt=key1_salt)
print(res.key_hex, res.iv_hex, res.kind, res.skd_uri, res.sel, res.verified)
```

`extract()` 返回 `KeyResult`，字段包括 `key`、`iv`、`kind`（`content` 或
`prefetch`）、`skd_uri`、`sel`、`variant`、`verified`，并提供 `key_hex`、
`iv_hex`、`to_dict()` 辅助方法。

## 目录结构

```text
rinha/contentkey.py    contentKey 解析与长度校验
rinha/prf.py           两阶段设备身份 PRF
rinha/unwrap.py        身份校验、KEY1 派生、密钥解包
rinha/kernel.py        整数核：解包材料 -> AES 密钥
rinha/constants.py     固定常量与选择子字节映射表
rinha/aes.py           纯 Python AES-128
rinha/extract.py       流程编排与 KeyResult
rinha/cli.py           命令行入口
rinha/classic/         Classic（sinf/sinf2）轨密钥推导
rinha/data/tables.zlib 核使用的压缩查找表
rinha/data/r5_*        音频 VM 的 x86 指令 IR 与数据镜像
rinha/data/r54_*       视频 VM 的字节码、rodata 与寄存器初值
rinha/data/r6_text_*   字幕轨 VM #3 的 rodata 表与寄存器初值
tools/decrypt.py       独立的 fMP4 SAMPLE-AES 样本解密器
tools/decrypt_classic.py  独立的 Classic 轨解密器
```

`tools/decrypt.py` 用于解密采用 SAMPLE-AES / cbcs 的分片 MP4：按样本解密完整的
16 字节块，样本末尾不足 16 字节的残块保持明文，并把 `enca` 改写为 `alac`。
它通过 `--content-key` 接收已派生的 32 位十六进制 AES 密钥，运行需要 `openssl`
在 `PATH` 中。

`tools/decrypt_classic.py` 面向 Classic 轨：音频每个样本做一次 AES-128-CBC，
视频从样本偏移 16 起每 512 字节解密 32 字节，解密后把 `enca`/`encv`/`sinf`
改名为 `mp4a`/`avc1`/`free`。密钥由 `--audio-key`/`--audio-iv`（以及视频对）
或 `--keys-json` 给出，AES 后端按已安装的库自动选择。

## Classic 曲目

较老的曲目不提供 `contentKey`，而是附带一个 `sinf2.der`。`rinha classic key`
接受 `sinf2.der` 文件路径、base64/hex 文本（容忍空白、换行、URL-safe `-_` 与
`base64:` 前缀）或 `-`（从 stdin 读取原始 DER 或 base64/hex），并将其还原成曲目的
AES-128 密钥与 IV：

```bash
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
rinha classic key "$SINF2_B64" --track text
echo "$SINF2_B64" | rinha classic key - --track text
也可以直接传入 `subPlaybackDispatch` plist（每首歌的分发文档，XML 或二进制均可）：
一次推导其中所有 asset、所有轨道的 key 与 IV，`--track` 可缩小范围。

```bash
rinha classic key subPlaybackDispatch.xml
rinha classic key subPlaybackDispatch.xml --track text --json
```

```json
{"songs": [{"songId": 1270807605,
            "assets": [{"flavor": "SDMV", "file_size": 53929534,
                        "tracks": [{"id": 1, "track": "video", "key": "...", "iv": "..."},
                                   {"id": 2, "track": "audio", "key": "...", "iv": "..."},
                                   {"id": 3, "track": "text",  "key": "...", "iv": "..."}]}]}]}
```

轨道 id 映射为 1 = 视频、2 = 音频、3 = 字幕；无法推导的条目会以 `error`
字段代替 `key`/`iv`。

```

```python
from rinha.classic import derive_track_key_iv

key, iv, steps = derive_track_key_iv(sinf2_bytes, "audio")
```

音频轨走整机 x86 模拟：把 sinf2 的 `05000002` 块展开成 88 个轮密钥字，再把
这些字解码回 AES-128 密钥。视频轨走字节码 VM：先得到 320 字节 `d98` 缓冲，
再用 AES 密钥调度在轮边界上的约束反解未知的 8x8 GF(2) 字节矩阵，最后从重建
出的轮密钥读出密钥。字幕轨（`--track text`，别名 `subtitle`/`clcp`，轨类型
`0x23`）运行纯 Python 的 VM #3 直线核捕获 88 个轮密钥字，并用 `M_INV_KR6_TEXT`
解码出 AES-128 密钥（样本仅前 `(len // 16) * 16` 字节经 AES-128-CBC 加密，
尾部残块与不足 16 字节的样本保持明文）。三条路径的 IV 均取自 sinf2 里的
`04 10` OCTET STRING。

Classic 支持所需的静态二进制表位于 `rinha/data` 下，全部采用惰性导入，
`import rinha` 与 `import rinha.classic` 仍然很轻。
## 常见报错

| 报错 | 原因 | 处理 |
| --- | --- | --- |
| `IdentityError: device identity required` | 缺少 `-d` 或 `-a` | 两个都补齐 |
| `IdentityError: key1_salt must be 8 bytes` | 长度不对 | 传 16 位十六进制 |
| `ContentKeyError` | 魔数或长度不符 | `00 05` 开头，452 或 468 字节 |
| `UnwrapError` | 结构校验未通过 | 设备身份不匹配，或数据被截断 |
| 警告 + `verified: False` | 468 字节预取形式无法用该身份解包 | 预期降级为预取常量 |
| `ValueError: no 04 10 IV block found in sinf2` | sinf2.der 被截断或不是 sinf2 | 重新提取曲目元数据 |

## 构建

```bash
python3 -m pip install build
python3 -m build          # 在 dist/ 下生成 wheel 与 sdist
```

## 中文文档

- `docs/ARCHITECTURE.zh-CN.md`：模块划分与数据流

英文说明见 `README.md`。

## 隐私

本包不收集任何信息、不打开网络套接字、不写日志，也不内置任何设备身份：两个身份
值都必须由调用方给出，缺失时抛 `IdentityError`，不会回退到内置值。工具打印的密钥
与 IV 属于敏感信息，请按密钥对待。

## 许可

MIT，见 `LICENSE`。
