# 第三方开源组件与许可声明（Third-Party Notices）

本项目（OpenListCryptLocal / OpenList Crypt 本地加密工具）自身以 **MIT + NO CLAUDE License (MITNC-1.0)** 发布（见根目录 [`LICENSE`](LICENSE)）。

本项目在构建 Windows 可执行文件（`OpenListCryptLocal.exe`）时使用了下列开源软件，或参考/移植了下列开源项目的实现。**各第三方组件仍分别适用其自身许可证**，不因本项目采用 MITNC-1.0 而改变。完整许可原文见 [`licenses/`](licenses/) 目录。

---

## 一、随可执行文件分发的第三方组件

| 组件 | 版本 | 用途 | 许可证 | 许可原文 |
|---|---|---|---|---|
| Python（解释器与标准库） | 3.13.x（打包自 3.13.12） | 运行时 | PSF License 2.0，以及 `Python-LICENSE.txt` 中列明的其他部件许可（含 bzip2、Tcl/Tk、Microsoft VC++ Runtime 分发条款等） | [`Python-LICENSE.txt`](licenses/Python-LICENSE.txt) |
| PyNaCl | 1.6.2 | XSalsa20-Poly1305 加密、scrypt 密钥派生、SecretBox | Apache-2.0 | [`PyNaCl-LICENSE.txt`](licenses/PyNaCl-LICENSE.txt) |
| libsodium（打包在 PyNaCl 的 `_sodium.pyd` 内） | 随 PyNaCl 1.6.2 内置 | 密码学原语实现 | ISC | [`libsodium-LICENSE.txt`](licenses/libsodium-LICENSE.txt) |
| cffi | 2.1.1 | PyNaCl 调用 libsodium 的 Python/C 绑定 | MIT-0（MIT No Attribution） | [`cffi-LICENSE.txt`](licenses/cffi-LICENSE.txt) |
| pycparser | 3.12 | cffi 的 C 解析器 | BSD-3-Clause | [`pycparser-LICENSE.txt`](licenses/pycparser-LICENSE.txt) |
| OpenSSL（`libcrypto-3-x64.dll`、`libssl-3-x64.dll`） | 3.5.x（Python 3.13.12 自带） | Python 的 `hashlib` / `_ssl` 等模块依赖 | Apache-2.0 | [`OpenSSL-LICENSE.txt`](licenses/OpenSSL-LICENSE.txt) |
| libffi（`libffi-8.dll`） | 8.x（Python 3.13.12 自带） | `_ctypes` 调用系统 API | MIT | [`libffi-LICENSE.txt`](licenses/libffi-LICENSE.txt) |
| PyInstaller（引导程序与运行时钩子） | 6.22.3 | 打包为单文件 exe | GPL-2.0-or-later，附 **Bootloader Exception**（允许将引导程序嵌入并分发到任意许可的程序中）；运行时钩子另按 Apache-2.0 | [`PyInstaller-COPYING.txt`](licenses/PyInstaller-COPYING.txt) |
| Microsoft Visual C++ Runtime（`VCRUNTIME140.dll`、`VCRUNTIME140_1.dll`） | — | 运行库（非开源） | Microsoft 可再分发组件条款（随 Python 附带） | 条款见 `Python-LICENSE.txt` 中 Microsoft 部分 |

## 二、参考 / 移植的开源实现

| 项目 | 许可证 | 在本项目中的使用方式 | 许可原文 |
|---|---|---|---|
| [rclone](https://github.com/rclone/rclone)（v1.75.2 的 `backend/crypt`、`obscure` 等） | MIT | `cipher.py` 按其 crypt 格式规范独立实现（密钥派生、文件头、64 KiB 分块加密、文件名 AES-256-EME / obfuscate / base64 / base32）；`aes.py`、`obscure.py` 按其算法实现 AES 与 `obscure` 编码；`tests/crosscheck_rclone.py` 仅本地测试时对照官方二进制 | [`rclone-COPYING.txt`](licenses/rclone-COPYING.txt) |
| [Max-Sum/base32768](https://github.com/Max-Sum/base32768) | MIT | `base32768.py` 移植其 SafeEncoding 字母表与编解码逻辑（rclone 的 base32768 编码来源） | [`base32768-LICENSE.txt`](licenses/base32768-LICENSE.txt) |
| [OpenList](https://github.com/OpenListTeam/OpenList) | AGPL-3.0 | **仅做配置项与密文格式的兼容**，未复制、修改或分发任何 OpenList 源代码 | 不适用（未包含其代码） |

> 说明：OpenList 本身是 AGPL-3.0 项目。本项目没有使用 OpenList 的代码，只是实现了与 rclone crypt 相同的文件格式，因此不构成对 OpenList 代码的衍生。若将来从 OpenList 复制代码，则必须遵守 AGPL-3.0（开源发布、提供完整对应源码等）。

## 三、仅开发 / 测试阶段使用（不随 exe 分发）

以下工具只在本机开发或自动化测试中使用，`OpenListCryptLocal.exe` 中不包含它们的代码，因此不构成对 exe 接收方的分发义务（若单独再分发这些工具，请遵守其各自许可）：

- PyInstaller 6.22.3、pyinstaller-hooks-contrib（打包工具，GPL-2.0-or-later + Bootloader Exception / Apache-2.0）
- playwright（Apache-2.0）、Pillow（MIT-CMU）、pywin32-ctypes（BSD-3-Clause）、altgraph（MIT）、pefile（MIT）、packaging（Apache-2.0 或 BSD-2-Clause）、setuptools（MIT）
- rclone.exe v1.75.2（MIT，仅用于交叉验证测试，未打入 exe）

---

## 四、你需要履行的义务（清单）

1. **保留本项目许可**：仓库根目录保留 [`LICENSE`](LICENSE)（MITNC-1.0），再分发源码或衍生作品时附上其版权声明、许可声明与 NO CLAUDE 条款；不得向被排除方（Anthropic 及其关联方）授予许可。
2. **随二进制附带第三方声明**：发布 `OpenListCryptLocal.exe` 时，把本文件及 [`licenses/`](licenses/) 中的许可原文一并提供给接收方（例如放在仓库、Release 页面说明并作为 Release 附件，或在发布包里附带）。本仓库已按此准备，Release 也附带了 `THIRD_PARTY_NOTICES.md`。
3. **不得删除第三方版权与许可声明**：源码中的版权/许可注释、本说明与 `licenses/` 文件都应保留；不要用项目名暗示 rclone、OpenList、PyNaCl 等官方背书。
4. **未修改第三方代码**：当前构建使用未修改的 PyInstaller、PyNaCl、cffi、pycparser、Python、OpenSSL、libffi、libsodium。如果你日后修改了它们：
   - Apache-2.0 组件（PyNaCl、OpenSSL、PyInstaller 运行时钩子）需注明修改并保留声明；
   - GPL 组件（PyInstaller 引导程序）修改后需按 GPL 提供对应源码；
   - BSD / MIT / ISC 组件需保留版权与许可文本。
5. **保留「原样提供」免责声明**：本项目的 MITNC-1.0 与各第三方许可均不附带担保，发布说明中不要移除免责声明。
6. **许可互不覆盖**：MITNC-1.0 只约束本项目原创部分；第三方组件仍按各自许可授权，不能把第三方代码重新声明为 MITNC-1.0 或更严格的限制。若你的 MITNC 限制与某第三方许可发生冲突，以该第三方许可为准。
7. **源码构建用户**：从源码运行/自行打包时，同样适用上述第三方许可；若修改并再分发第三方源码，需遵守对应许可（尤其是 PyInstaller 引导程序的 GPL 部分）。

> 以上为基于项目当前依赖的整理，不构成法律意见；如用于商业发行，建议按需请法务复核。
