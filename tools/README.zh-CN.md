# tools

仓库附带的脚本，不随 `pip install rinha` 安装。全部在仓库根目录用 `python3` 运行，
脚本会把仓库根加入 `sys.path`，因此不需要先 `pip install`。

English version: [README.md](README.md).

| 脚本 | 用途 |
| --- | --- |
| `decrypt.py` | 解密 SAMPLE-AES/cbcs 的分片 MP4 |
| `decrypt_classic.py` | 解密 Classic 轨（音频、视频、字幕） |
| `fetch_key.py` | 从本地 helper 服务取回 contentKey 或 sinf2，输出 Key/IV |

## decrypt.py

解密采用 SAMPLE-AES/cbcs 的分片 MP4。需要 PATH 上有 `openssl`。

```bash
python3 tools/decrypt.py in.mp4 out.mp4 --content-key HEX [--prefetch-key HEX]
```

| 参数 | 说明 |
| --- | --- |
| `in.mp4` `out.mp4` | 输入与输出文件，位置参数，必填 |
| `--content-key HEX` | 32 位十六进制轨密钥，必填 |
| `--prefetch-key HEX` | 预取段（`P000000000/s1/e1`）使用的密钥，有内置默认值 |

密钥先用 `rinha extract` 取得：

```bash
python3 -m rinha extract <contentKey> -d <device-id>
```

处理规则：每个样本单独用 AES-128-CBC 解密，IV 取 `tenc` 的 `default_constant_IV`；
只处理完整的 16 字节块，结尾不足 16 字节的部分保持明文；输出中 `enca` 样本条目改为
`alac`，并移除 `sinf` 加密元数据。

## decrypt_classic.py

解密 Classic 轨文件。密钥可以用命令行给，也可以从 JSON 读。

```bash
# 命令行给密钥
python3 tools/decrypt_classic.py in.m4v out.m4v \
    --audio-key HEX --audio-iv HEX --video-key HEX --video-iv HEX \
    [--text-key HEX --text-iv HEX]

# 从 JSON 读密钥
python3 tools/decrypt_classic.py in.m4v out.m4v --keys-json keys.json
```

| 参数 | 说明 |
| --- | --- |
| `in.m4v` `out.m4v` | 输入与输出文件，位置参数，必填 |
| `--audio-key` `--audio-iv` | 音频轨密钥与 IV |
| `--video-key` `--video-iv` | 视频轨密钥与 IV |
| `--text-key` `--text-iv` | 字幕（clcp）轨密钥与 IV |
| `--keys-json` | 含 `tracks.audio` / `tracks.video` / `tracks.text` 的 JSON 文件 |
| `--tracks` | `both`（默认，音频+视频）、`audio`、`video`、`text`、`all`（音频+视频+字幕） |
| `--keep-boxes` | 不重写样本条目与 `sinf` 盒子 |

`--keys-json` 的结构（`subtitle` 是 `text` 的别名）：

```json
{
  "tracks": {
    "audio": { "key": "...", "iv": "..." },
    "video": { "key": "...", "iv": "..." },
    "text":  { "key": "...", "iv": "..." }
  }
}
```

密钥由 `rinha.classic.derive_track_key_iv` 从 sinf2 推导；`decrypt_classic.py` 只负责
用给定密钥解密。解密后 `enca`/`encv`/`sinf` 分别改为 `mp4a`/`avc1`/`free`，字幕样本
条目 `p608` 保留原名而只把内部 `sinf` 改为 `free`，这样播放器按明文解码。

AES 后端按可用性选择：pycryptodome → cryptography → `rinha.aes`（纯 Python，无依赖但慢）。

## fetch_key.py

从本地 helper 服务取回一个条目的 contentKey 或 sinf2，直接打印 Key/IV。脚本只与
该服务通信，不访问其他网络地址。

```bash
python3 tools/fetch_key.py --url '<条目页面 URL>'
python3 tools/fetch_key.py --adam-id <ID> --track video --json
python3 tools/fetch_key.py --adam-id <ID> --uri skd://HOST/pTRACKID/c6
```

| 参数 | 说明 |
| --- | --- |
| `--url` | 条目页面 URL，从中解析资产 id |
| `--adam-id` | 数字资产 id，可与 `--url` 二选一 |
| `--wrapper` | helper 服务地址，默认 `http://127.0.0.1:12340` |
| `--uri` | 直接指定 `skd://` 密钥 URI，可重复，指定后跳过 `/m3u8` |
| `--track` | Classic 路径的轨类型：`audio`（默认）、`video`、`text`、`subtitle`、`clcp` |
| `--device-id` | 覆盖 `/key` 返回的 device_id |
| `--key1` | 覆盖 16 字节 KEY1（hex） |
| `--timeout` | 单次请求超时秒数，默认 30 |
| `--skip-streaming` | 不调用 `/key` |
| `--skip-classic` | 不调用 `/m3u8` |
| `--json` | 输出 JSON |
| `--verbose` | 打印每次尝试的说明 |

工作流程：先取 `/m3u8` 指向的播放清单，从清单的 `EXT-X-SESSION-KEY` 行读出该条目
实际使用的 `skd://` 密钥 URI，把它交给 `/key` 取回 contentKey，再用 `rinha.extract`
解出 Key/IV。`--track` 指定的轨类型同时走 `/m3u8` 响应里的 per-asset sinf2，经
`rinha.classic` 推导出该轨的 Key/IV。

文本输出：

```text
adamId  1234567890
track   audio

streaming kind=content variant=compact sel=7
  key  <32 位 hex>
  iv   <32 位 hex>
  uri  skd://HOST/pCONTENTID/cN
  skd  skd://HOST/pCONTENTID/cN
  dev  <device id>

classic asset=0 sinf=1 len=2674
  key  <32 位 hex>
  iv   <32 位 hex>
```

`--json` 输出 `{adamId, track, results: [...], notes: [...]}`；`results` 每项的
`source` 为 `streaming` 或 `classic`，streaming 项含 `keyUri`/`skdUri`/`deviceId`/
`variant`/`kind`/`sel`/`verified`/`key`/`iv`，classic 项含 `asset`/`sinfId`/
`sinf2Len`/`track`/`steps`/`key`/`iv`。

退出码：`0` 取到至少一条结果，`1` 没有结果，`2` 无法解析资产 id。
