# rinha

从曲目自带的 `contentKey` 与其签发设备的身份，直接推导出该曲目 AES-128-CBC 的
密钥与 IV。携带 `sinf2.der` 的 Classic 老轨同样支持。

- 纯 Python，只用标准库，无第三方依赖。
- 不访问网络、不起子进程、不写日志。
- 需要 Python 3.9 或更新版本，MIT 许可。

## 安装

```bash
python3 -m pip install .
```

`dist/` 下有预先构建的 wheel 与 sdist，可用 `dist/SHA256SUMS` 校验。

## 快速开始

```bash
rinha prefetch                            # 预取分段的 key/IV
rinha extract key.ck -d <device_id>       # 单曲 key 与 IV
rinha extract key.ck -d <device_id> --json
rinha decrypt in.bin out.bin -k key.ck -d <device_id>
rinha classic key sinf2.der --track audio
```

## 命令

| 命令 | 作用 |
| --- | --- |
| `rinha extract` | 解析 contentKey、解包并输出 AES-128 密钥与 IV |
| `rinha prefetch` | 输出预取分段使用的内置 key/IV |
| `rinha decrypt` | 用推导出的 key/IV 解密 16 字节对齐的样本 |
| `rinha classic key` | 从 `sinf2.der` 或 dispatch plist 推导 key/IV |

### `rinha extract <contentKey>`

| 参数 | 含义 |
| --- | --- |
| `-d`、`--device-id` | 源设备的 `device_infos[8]` 串（8..80 字节），必填 |
| `--cert` | 客户端证书（DER），从中读取 20 字节扩展载荷 |
| `--cert-oid` | 直接给出该 20 字节载荷的十六进制，优先于 `--cert` |
| `--key1` | 16 字节十六进制 KEY1，完全跳过身份推导 |
| `--no-strict` | 跳过解包后的 TLV 结构校验 |
| `--json` | 输出 JSON |

`<contentKey>` 支持文件路径、base64 或十六进制字符串、键位于 `data.contentKey`
的 JSON 文件，以及用 `-` 表示标准输入。

KEY1 salt 是客户端的构建期常量，不作为参数：只需要设备 id，可选再给证书载荷。

### 输出

```text
kind    : content
key     : <32 位十六进制>
iv      : <32 位十六进制>
variant : compact
verified: True
skd_uri : skd://<host>/<store id>/<track>
sel     : 5
```

`kind` 为 `content` 表示常规 452 字节密钥，为 `prefetch` 表示 468 字节预取形式。
`verified: False` 表示用当前身份无法解包，已回退到内置预取常量，并在 stderr
打印警告。

## Python 调用

```python
from rinha import extract

res = extract(blob, device_id=device_id)
print(res.key_hex, res.iv_hex, res.kind, res.skd_uri, res.sel, res.verified)
```

| 字段 | 含义 |
| --- | --- |
| `key`、`key_hex` | 16 字节 AES-128 密钥及其十六进制 |
| `iv`、`iv_hex` | 16 字节 CBC IV 及其十六进制 |
| `kind` | `content` 或 `prefetch` |
| `skd_uri` | 载荷携带的 key URI |
| `sel` | 整数核给出的选择子，预取结果为 `None` |
| `variant` | contentKey 的封装变体 |
| `verified` | 解包与结构校验是否通过 |
| `to_dict()` | 上述字段组成的字典 |

更底层的接口：`ContentKey.parse()`、`DeviceIdentity.load()`、`derive_key1()`、
`unwrap_content_key()`、`extract_cert_oid()`、`prefetch_key_iv()`。

## Classic 轨

老轨不自带 contentKey，而是给一个 `sinf2.der`：

```bash
rinha classic key sinf2.der --track audio
rinha classic key sinf2.der --track video --json
rinha classic key sinf2.der --track text --json
rinha classic key "$SINF2_B64" --track text
echo "$SINF2_B64" | rinha classic key - --track text
```

`--track` 取 `audio`、`video`、`text`（别名 `subtitle`、`clcp`）。输入可以是文件
路径、base64 或十六进制字符串、标准输入，或 `subPlaybackDispatch` plist（XML
或二进制）。给 plist 时一次推导其中所有 asset 与轨道；`-j/--jobs` 用多进程并行，
`--progress` 在 stderr 打印逐轨进度。

```json
{"songs": [{"songId": 1270807605,
            "assets": [{"flavor": "SDMV", "file_size": 53929534,
                        "tracks": [{"id": 1, "track": "video", "key": "...", "iv": "..."},
                                   {"id": 2, "track": "audio", "key": "...", "iv": "..."},
                                   {"id": 3, "track": "text",  "key": "...", "iv": "..."}]}]}]}
```

轨道 id 对应关系为 1 = 视频、2 = 音频、3 = 字幕。推导失败的条目用 `error` 字段
代替 `key` 与 `iv`。

```python
from rinha.classic import derive_track_key_iv

key, iv, steps = derive_track_key_iv(sinf2_bytes, "audio")
```

音频与字幕轨执行客户端 VM 的直写直线核，视频轨执行字节码 VM 并从 AES 密钥调度
反解密钥。推导细节见 `docs/ARCHITECTURE.zh-CN.md`。

## 辅助脚本

| 脚本 | 作用 |
| --- | --- |
| `tools/decrypt.py` | 解密使用 SAMPLE-AES/cbcs 的分片 MP4；需要 `--content-key` 与 PATH 上的 `openssl` |
| `tools/decrypt_classic.py` | 用 `--audio-key`/`--audio-iv`、视频对或 `--keys-json` 解密 Classic 轨文件 |
| `tools/bench_classic.py` | 音频与字幕 VM 推导的性能测试 |
| `tools/bench_dispatch.py` | dispatch 推导的性能测试与一致性对照 |
| `tools/verify_classic_text.py` | 用参考文件校验解密后的字幕轨 |

这些脚本不随包安装。

## 常见错误

| 报错 | 原因 | 处理 |
| --- | --- | --- |
| `IdentityError: device identity required` | 没给 `-d` | 传 `-d` |
| `ContentKeyError` | 魔数或长度不对 | `00 05` 前缀，452 或 468 字节 |
| `UnwrapError` | 结构校验失败 | 身份不匹配或输入被截断 |
| 警告且 `verified: False` | 468 字节预取形式用当前身份解不开 | 预期回退到预取常量 |
| `ValueError: no 04 10 IV block found in sinf2` | sinf2 被截断或不是 sinf2 | 重新提取轨元数据 |

## 构建

```bash
python3 -m pip install build
python3 -m build
```

## 文档

- `docs/ARCHITECTURE.zh-CN.md`：模块划分、数据流与推导细节
- `docs/ARCHITECTURE.md`：同一份架构文档的英文版
- `README.md`：本文件对应的英文说明

## 隐私

本包不收集任何信息、不打开网络套接字、不写日志，也不内置任何设备身份：`-d` /
`device_id` 必须由调用方给出，缺失时抛 `IdentityError`，不会回退到内置值。工具
打印的密钥与 IV 属于敏感信息，请按密钥对待。

## 许可

MIT，见 `LICENSE`。

