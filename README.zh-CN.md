# rinha

从曲目的 `contentKey` 与签发该密钥的设备身份，推导出曲目使用的 AES-128-CBC
密钥与 IV。

- 纯 Python，无第三方依赖，不访问网络，不调用外部进程（可选的 `tools/decrypt.py`
  辅助脚本是唯一例外）。
- 需要 Python 3.9 或更新版本。
- 采用 MIT 许可。

## 安装

```bash
python3 -m pip install .
# 或
python3 -m pip install dist/rinha-1.0.0-py3-none-any.whl
```

## 用法

```bash
rinha prefetch                       # 预取（P000000000）分段使用的 key/IV
rinha extract <contentKey> -d <device_id> -a <android_id>
rinha extract <contentKey> -d <device_id> -a <android_id> --json
rinha decrypt in.bin out.bin -k <contentKey> -d <device_id> -a <android_id>
rinha decrypt in.bin out.bin --prefetch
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

res = extract(blob, device_id=device_id, android_id=android_id)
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
rinha/data/tables.zlib 核使用的压缩查找表
tools/decrypt.py       独立的 fMP4 SAMPLE-AES 样本解密器
```

`tools/decrypt.py` 用于解密采用 SAMPLE-AES / cbcs 的分片 MP4：按样本解密完整的
16 字节块，样本末尾不足 16 字节的残块保持明文，并把 `enca` 改写为 `alac`。
它通过 `--content-key` 接收已派生的 32 位十六进制 AES 密钥，运行需要 `openssl`
在 `PATH` 中。

## 常见报错

| 报错 | 原因 | 处理 |
| --- | --- | --- |
| `IdentityError: device identity required` | 缺少 `-d` 或 `-a` | 两个都补齐 |
| `IdentityError: android_id must be 8 bytes` | 长度不对 | 传 16 位十六进制 |
| `ContentKeyError` | 魔数或长度不符 | `00 05` 开头，452 或 468 字节 |
| `UnwrapError` | 结构校验未通过 | 设备身份不匹配，或数据被截断 |
| 警告 + `verified: False` | 468 字节预取形式无法用该身份解包 | 预期降级为预取常量 |

## 构建

```bash
python3 -m pip install build
python3 -m build          # 生成 dist/rinha-1.0.0-py3-none-any.whl 与 .tar.gz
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
