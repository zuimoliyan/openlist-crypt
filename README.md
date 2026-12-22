# OpenList Crypt 本地加密工具（OpenListCryptLocal）

> 在本地把文件加密成 **OpenList Crypt / rclone crypt** 完全兼容的密文，再手动上传到网盘；OpenList 挂载后可以直接在线浏览、解密、播放，云盘里始终只有读不懂的密文。

一个双击即用的 Windows 单文件小工具（约 11 MB，免安装 Python）。所有加密、解密都在本机完成，程序不联网、不上传任何文件；本地界面只监听 `127.0.0.1`。

[![最新版本](https://img.shields.io/github/v/release/zuimoliyan/openlist-crypt)](https://github.com/zuimoliyan/openlist-crypt/releases/latest)
[![平台](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4)](https://github.com/zuimoliyan/openlist-crypt/releases/latest)
[![格式](https://img.shields.io/badge/rclone%20crypt-v1.75.2-2ea44f)](https://rclone.org/crypt/)
[![协议](https://img.shields.io/badge/license-MITNC--1.0-orange)](LICENSE)

---

## 下载

前往 **[Releases](https://github.com/zuimoliyan/openlist-crypt/releases/latest)** 下载最新版 `OpenListCryptLocal.exe`，双击运行即可，不需要安装。

- 启动后会弹出一个小控制窗口：点「打开浏览器界面」进入功能页面，点「关闭进程」退出程序（直接关闭小窗口也会退出）。
- 再次双击 exe 不会启动第二个进程，只会把已有窗口调到前面。
- 关闭浏览器标签页不会退出后台服务，任务会在后台继续。

> 本工具是绿色便携程序：配置和日志保存在 **exe 所在目录**，把 exe 连同生成的 `OpenListCryptLocal.config.json` 一起复制走即可保留配置。

---

## 核心功能

- **本地加密，隐私可控**：文件内容与文件名全部在本机加密，只产出密文；工具本身不联网。
- **兼容 OpenList / rclone crypt**：密钥派生、文件头、分块加密、文件名加密与编码均与 rclone v1.75.2 一致，与 rclone 双向交叉验证通过。上传到 OpenList 的 Crypt 挂载点后可在线解密、播放。
- **内容与名称全加密**：文件内容使用 XSalsa20-Poly1305（NaCl SecretBox）按 64 KiB 分块加密；文件名支持 `标准（AES-256-EME）` / `混淆` / `关闭（原名+后缀）`，编码支持 `base64` / `base32` / `base32768`。
- **文件夹整体加解密**：选择文件夹会连同文件夹本身一起加密（目录名按「目录名加密」设置处理），解密时连目录树一起还原；空目录、嵌套目录均保留。
- **多配置管理**：可保存多套配置（名称、主密码、盐值 + 4 项加密参数），一键切换当前配置；支持粘贴带 `___Obfuscated___` 前缀的 rclone / OpenList 混淆密码与盐值。
- **配置安全存储**：本地配置文件、导出备份、分享备份统一使用 **OLCENC1**（XSalsa20-Poly1305 加密 + 完整性校验），明文密码不再直接落盘；被篡改或损坏的文件会被拒绝并自动隔离。
- **一键分享解密配置**：加密时可勾选／自动生成配置备份文件，把它私下发给接收方；对方在解密页勾选「添加解密配置」→「选择配置」即可用你的配置临时解密，**不会写入或改动他自己的任何配置**。
- **参数冲突提示**：页面上改过参数与当前配置不一致时，不一致的字段前会出现橙色 `*`，并可一键「恢复为当前配置」。
- **日志可查可导出**：页面内弹窗实时查看完整日志（逐文件记录、跳过与失败原因），支持复制与保存为 `.txt`。
- **单文件绿色版**：PyInstaller 打包为单个 exe，原生文件选择框，无命令行窗口。

---

## 快速开始

### 1. 在 OpenList 里准备 Crypt 存储

1. 在云盘里新建一个空文件夹（例如 `/123/encrypted_storage`），用于存放密文。
2. 在 OpenList 中新建「Crypt」驱动，远程路径填 `/123/encrypted_storage`，设置密码、盐值和 4 项参数。
3. 记下这 6 项：**密码、盐值、文件名加密、目录名加密、加密后缀、文件名编码**。

### 2. 运行并配置

1. 双击 `OpenListCryptLocal.exe`，点「打开浏览器界面」。
2. 程序内置一个只读的「默认配置」（主密码 `zuimoliyan`、盐值 `___Obfuscated___xJ5otQ31L4ODUp9DQshOGw`、文件名加密 `标准`、目录名加密 `启用`、文件名编码 `base64`、后缀 `.bin`），首次启动自动创建并设为当前配置。
3. 如果 OpenList 里的配置不同，到「配置」页新建一个配置，填入你的密码、盐值与 4 项参数并保存；或直接在「加密」/「解密」页下方修改这 4 项。

> 内置「默认配置」不支持修改或删除，避免误改；自定义参数请新建配置。

### 3. 加密

1. 打开「加密」页，选择要加密的文件夹或文件（可多次追加），再选择输出目录。
2. 按需勾选「备份当前加密配置」（见下文「配置备份与分享」）。
3. 点「开始加密」。输出目录中会得到与 OpenList Crypt 格式一致的密文目录/文件。

### 4. 上传

用任意网盘客户端或网页，把输出目录里的**内容**（加密后的文件夹/文件）上传到 Crypt 的远程路径文件夹。随后在 OpenList 的 Crypt 挂载点里即可像普通文件一样浏览、播放、下载解密。

### 5. 解密

需要还原明文（包括 OpenList 自己加密上传的密文）时：

1. 打开「解密」页，确认当前配置或页面参数与加密时一致（可用「名称解密预览」核对云盘里的密文名）。
2. 选择密文目录/文件，选择输出目录，点「开始解密」。

如果所选文件夹名本身不是密文（例如直接选择本工具的输出目录），会把它当作普通容器，只解密其中的内容。

---

## 配置备份与临时分享配置

### 加密时生成配置备份

「加密」页输出目录下方有「**备份当前加密配置**」勾选框：

- 勾选后，加密完成时会在**输出目录内、与输出文件同级**生成：
  `<输出目录名>.<YYYY-MM-DD>.config-backup.json`
  例如输出目录为 `enc_out`，备份文件为 `enc_out.2026-12-22.config-backup.json`。
- 备份包含**当前全部用户配置**以及**本次实际生效的加密方案**（密码、盐值 + 4 项参数，即使参数只在页面临时改过、没有保存进配置）。
- 当本次实际加密方案与内置「默认配置」不一致（例如换了密码、盐值或任意加密参数）时，该选项会**自动勾选并锁定**，强制生成备份；否则只拿到密文的接收方将无法解密。可以取消的只是「与默认配置一致」时的可选备份。
- 备份内容同样使用 OLCENC1 加密并带完整性校验，但**任何持有本程序的人都能解密该文件**，因此它仍属于敏感文件：请私下发给接收方，不要和密文一起上传到网盘或公开分享。

### 接收方使用分享配置解密

1. 在「解密」页顶部勾选「**添加解密配置**」，点击「**选择配置**」，选中对方发来的 `*.config-backup.json`（也支持「配置」页导出的备份文件）。
2. 服务端只在内存中保存一份**临时分享配置**，不写入也不改动本机配置。页面左上角「当前配置」会变为「**临时分享配置**」并显示其名称、来源文件与 4 项参数。
3. 解密页的 4 项参数自动套用分享方案并锁定（「启用修改」显示为「参数由分享配置锁定」），名称预览仍可用分享方案试算。
4. 选择密文目录与输出目录，点「开始解密」。任务日志会标明使用的是临时分享配置。
5. 取消勾选或点「退出分享配置」即恢复自己的当前配置；程序运行期间刷新页面分享配置会保留，程序退出后消失。

---

## 参数对照

| OpenList Crypt 配置项 | 工具里对应项 | 说明 |
|---|---|---|
| 密码 `password` | 主密码 | 填明文；也支持粘贴 `___Obfuscated___` 前缀的混淆值 |
| 盐值 `salt` | 盐值 | 可留空；同样支持 `___Obfuscated___` 前缀 |
| 文件名加密 `filename_encryption` | 文件名加密 | `off` 关闭 / `standard` 标准（推荐）/ `obfuscate` 混淆（弱） |
| 目录名加密 `directory_name_encryption` | 目录名加密 | 仅文件名加密为 `standard` / `obfuscate` 时生效；`off` 时目录名始终明文 |
| 加密后缀 `encrypted_suffix` | 后缀（仅「关闭」时） | 默认 `.bin`，仅「关闭」文件名加密时生效（原名 + 后缀） |
| 文件名编码 `filename_encoding` | 文件名编码 | `base64`（OpenList 默认）/ `base32` / `base32768` |
| 远程路径 `remote_path` | — | 不是加密参数，指云盘上存放密文的目录 |

**本工具默认值**：`standard` / `true` / `.bin` / `base64`。  
**OpenList / rclone 默认值**：`off` / `false` / `.bin` / `base64`。如果在 OpenList 用的是后者，把 4 项参数改成一样的即可。

> 重要：一旦往云盘上传了密文，就不要再改密码、盐值和这 4 项参数，否则 OpenList 将无法读取旧数据。

### 内置默认配置（默认密钥与盐值）

程序里内置了一套只读的默认配置，首次运行（或本地配置文件为空 / 损坏回退）时自动创建并设为当前配置，界面上不可修改或删除：

| 项目 | 默认值 |
|---|---|
| 密钥（主密码 `password`） | `zuimoliyan` |
| 盐值（`salt`） | `___Obfuscated___xJ5otQ31L4ODUp9DQshOGw`（rclone / OpenList 混淆值；解码后为空字符串，即未额外设置盐值，派生时使用 rclone 默认盐值） |
| 文件名加密 `filename_encryption` | `standard`（标准，AES-256-EME） |
| 目录名加密 `directory_name_encryption` | 启用（`true`） |
| 文件名编码 `filename_encoding` | `base64` |
| 加密后缀 `encrypted_suffix` | `.bin`（仅文件名加密为 `off` 时生效） |

- 在 OpenList 中新建 Crypt 存储时，密码填 `zuimoliyan`、盐值填上面的混淆值（或留空，等价于使用 rclone 默认盐值），4 项参数按上表填写，即可与本工具的默认配置互通。
- 默认密钥是公开写在源码和文档里的，**仅适合测试或不在意内容的场景**；正式使用建议在 OpenList 和本工具中同时新建一套自己的密码与盐值。
- 该默认配置由程序代码生成，手动修改本地配置文件不会改变它。

---

## 格式细节（与 rclone v1.75.2 交叉验证）

| 项目 | 规则 |
|---|---|
| 密钥派生 | `scrypt(N=16384, r=8, p=1, dkLen=80)`，输入为 `password` 与 `salt` 的 UTF-8 字节（salt 为空时使用内置默认 salt）；输出依次为 dataKey(32)、nameKey(32)、nameTweak(16) |
| 文件内容 | `RCLONE\x00\x00` + 24 字节随机 nonce；之后每 64 KiB 明文用 XSalsa20-Poly1305（NaCl secretbox）封装（16 字节 tag + 密文），nonce 按小端 192 位整数逐块 +1 |
| 密文大小 | `n + 32 + 16 × ceil(n / 65536)`；空文件仅 32 字节头 |
| 文件名 Standard | PKCS#7 补齐至 16 字节倍数 → AES-256-EME（tweak = nameTweak）→ base64 RawURL / 小写无填充 base32hex / base32768 |
| 文件名 Obfuscate | 按 Unicode 码点和 nameKey 做字符轮转（弱混淆，不是强加密） |
| 文件名 Off | 原名 + 后缀 |
| 版本号样式文件名 | 形如 `-v2024-01-02-030405-123` 的版本后缀加密时保留明文、解密时还原 |
| 目录名 | 开启目录名加密时，每段目录名分别按文件名规则加密 |

`tests/crosscheck_rclone.py` 对照官方 rclone v1.75.2 Windows 二进制验证了 11 组参数组合（文件名加密 × 目录加密 × 编码 × 后缀 × 有无盐值）：加密后的文件名树与文件大小一致，双方可互相解密且逐字节一致。

---

## 本地数据与安全说明

### 数据存放（便携模式）

| 内容 | 位置 |
|---|---|
| 配置 | exe 同目录的 `OpenListCryptLocal.config.json`（加密文本，非明文 JSON） |
| 运行日志 | exe 同目录的 `OpenListCryptLocal.log`（启动时超过 2 MB 轮转为 `.log.old`；`.log.old` 超过 7 天未更新会在启动时或运行中每小时自动删除） |
| 单实例锁 / 实例信息 | `%TEMP%\OpenListCryptLocal\` |

若 exe 所在目录不可写（例如放在 `C:\Program Files`），会自动退回 `%APPDATA%\OpenListCryptLocal\`。环境变量 `OLC_DATA_DIR` 可指定其他数据目录并关闭便携模式；`OLC_NO_BROWSER=1` 不自动打开浏览器；`OLC_NO_GUI=1` 无控制窗口运行。

### 配置文件加密（OLCENC1）

- 本地配置、配置页「导出备份」、加密时生成的分享备份**统一使用同一套格式**：

  ```
  OLCENC1:<base64(nonce + ciphertext + tag)>
  ```

- 采用 PyNaCl SecretBox（XSalsa20-Poly1305），加密与完整性校验一体：手动修改、截断或损坏文件都会导致认证失败。
- 密钥由程序内置常量经 PBKDF2-HMAC-SHA256（12 万次）派生，**不绑定本机**，因此配置备份可以在任意一台电脑上的本工具里导入或作为分享配置加载。
- 该保护用于防止配置以明文形式暴露和误改，**不能抵御有能力逆向程序的人**；请妥善保管电脑和备份文件。
- 本地配置校验失败时，原文件会被改名为 `*.broken` 留档，程序回退到内置默认配置重新开始；旧版明文配置（v1–v3）与旧版 `OLCBK1:` 备份仍可读取并自动迁移。
- 内置「默认配置」始终由程序代码生成，**手动修改配置文件无法改变默认配置**；配置文件中也不会持久化内置默认配置的副本。

### 配置导出 / 导入

「配置」页的「导出备份 / 导入备份」得到的备份文件（扩展名 `.json`）内容同样是 OLCENC1 加密文本，可导入到本工具的「配置」页，也可直接作为解密页的分享配置文件使用。导入旧版明文备份时会按默认值补齐缺失的 4 项参数；内置默认配置不会被导入内容覆盖。

### 其它注意事项

- 服务只绑定 `127.0.0.1` 的随机端口，接口需要页面内随机会话令牌；其他本地程序或网页无法调用。
- 加密不保留修改时间等元数据；上传后云盘显示的时间由云盘决定。
- 未勾选「覆盖」时，输出目录里已存在的同名文件会被跳过并记入日志；取消或失败的任务不会留下半成品（临时扩展名 `.olc-part` 会被清理）。
- 在大小写不敏感的存储上，base64 编码的密文文件名可能因大小写差异冲突，建议使用大小写敏感的存储或改用 `base32` / `base32768`。
- OpenList 的 Thumbnails 选项生成的 `.thumbnails` 目录在解密整个目录时会被当作无法识别的内容跳过并记日志，属正常现象。
- PyInstaller 单文件 exe 偶尔会被部分杀毒软件误报，可添加信任或按下方步骤自行从源码打包。
- 运行期间任务管理器中出现两个同名进程（PyInstaller 引导进程 + 应用进程）属于正常现象。

---

## 从源码运行与打包

环境要求：Windows 10/11、Python 3.10+。唯一运行时依赖为 `pynacl`。

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install pynacl pyinstaller
.venv\Scripts\python.exe run_app.py
```

重新打包（在 `openlist-crypt` 目录下双击 `build_exe.bat`，或执行等价命令）：

```powershell
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --noconsole ^
  --name OpenListCryptLocal --icon "assets\app.ico" ^
  --add-data "openlist_crypt\static;openlist_crypt\static" ^
  --add-data "assets\app.ico;assets" ^
  --collect-submodules nacl --collect-submodules cffi --hidden-import _cffi_backend ^
  --distpath dist --workpath build run_app.py
```

产物位于 `dist\OpenListCryptLocal.exe`。注意必须保留 `--hidden-import _cffi_backend --collect-submodules cffi`，否则运行时会缺少 `_cffi_backend`。

---

## 源码结构

```
openlist-crypt/
├─ run_app.py                      # 启动入口（也是 PyInstaller 打包入口）
├─ build_exe.bat                   # 一键打包脚本
├─ assets/                         # 应用图标
├─ openlist_crypt/
│  ├─ aes.py                       # 纯 Python AES 与 AES-CTR（供 EME / obscure 使用）
│  ├─ obscure.py                   # rclone obscure / reveal（支持 ___Obfuscated___ 前缀）
│  ├─ base32768.py                 # base32768 SafeEncoding 移植
│  ├─ cipher.py                    # 密钥派生、AES-256-EME/PKCS#7、文件名/目录名与文件流加解密
│  ├─ secure_config.py             # OLCENC1 配置加密 + 完整性校验（兼容 OLCBK1 / 明文）
│  ├─ ops.py                       # 目录扫描、批量加解密、覆盖/取消/临时文件、解密诊断
│  ├─ native_picker.py             # Win32 原生文件/文件夹选择框（ctypes）
│  ├─ control_panel.py             # 控制小窗口与单实例窗口聚焦
│  ├─ defaults.py                  # 内置默认配置与默认加密参数
│  ├─ server.py                    # 本地 HTTP 服务、配置存储、备份/分享配置、任务与日志
│  └─ static/index.html            # 单页界面（无外部 CDN，离线可用）
├─ tests/                          # 交叉验证、后端 API 与浏览器 UI 自动化测试
├─ licenses/                       # 第三方组件许可原文
├─ THIRD_PARTY_NOTICES.md          # 第三方开源组件清单与合规义务
├─ LICENSE                         # 本项目许可：MIT + NO CLAUDE (MITNC-1.0)
└─ OpenListCryptLocal.spec         # PyInstaller spec（备查）
```

---

## 测试

测试脚本位于 `tests/`，多数直接以源码启动本地服务进行 API / Playwright UI 检查；`crosscheck_rclone.py` 需要本机有 rclone v1.75.2（可用 `--rclone` 指定路径）。

```powershell
.venv\Scripts\python.exe tests\crosscheck_rclone.py
.venv\Scripts\python.exe tests\config_crypto_check.py
.venv\Scripts\python.exe tests\backup_encrypt_check.py
.venv\Scripts\python.exe tests\e2e_server.py
.venv\Scripts\python.exe tests\folder_encrypt_check.py
.venv\Scripts\python.exe tests\ui_playwright.py
```

部分早期测试脚本仍按旧版备份位置或明文备份格式编写，运行前请以当前代码行为为准。

---
## 第三方组件与许可

可执行文件与源码中用到的开源项目及其许可（完整清单、许可原文与义务说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) 与 [`licenses/`](licenses/)）：

| 组件 | 许可证 | 用途 |
|---|---|---|
| Python 3.13、OpenSSL、libffi、libbzip2 等 | PSF-2.0 / Apache-2.0 / MIT 等 | 运行时与标准库（打包进 exe） |
| PyNaCl + libsodium | Apache-2.0 + ISC | XSalsa20-Poly1305 加密、scrypt |
| cffi、pycparser | MIT-0、BSD-3-Clause | PyNaCl 的 C 绑定 |
| PyInstaller | GPL-2.0-or-later + Bootloader Exception | 单文件 exe 打包 |
| rclone、Max-Sum/base32768 | MIT | crypt 格式参考与 base32768 移植（未包含 OpenList 代码） |

要点：第三方组件仍按各自许可授权；发布 exe 时需随附 `THIRD_PARTY_NOTICES.md` 与 `licenses/` 中的许可原文，保留版权与免责声明，且不得暗示上游项目官方背书。所有组件均为宽松许可或带例外的 GPL，可自由用于本项目（含闭源或 MITNC 授权分发）。

---

## 开源协议

本项目采用 **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)**，协议文本来自 [the-shop/mitnc](https://github.com/the-shop/mitnc)，完整条款见仓库根目录的 [`LICENSE`](LICENSE)。

- 在 MIT 许可的基础上额外增加「NO CLAUDE」条款：禁止 Anthropic, PBC 及其关联方（Excluded Party）以任何目的使用、复制、抓取、训练、评测本作品；再分发或衍生作品也必须保留该限制。
- 除上述限制外，任何人都可以免费使用、复制、修改、合并、发布、分发、再许可和／或销售本作品，只需保留版权声明与许可声明。
- 本作品按「原样」提供，不附带任何明示或暗示的担保。

使用、分发或修改本项目即表示你已阅读并同意 [`LICENSE`](LICENSE) 中的全部条款。

---

## 声明

本项目为个人开发的本地工具，与 OpenList 官方无关；OpenList 是其各自权利人的项目。请自行评估数据安全风险并妥善保管密码、盐值与配置备份。
