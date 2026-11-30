# InstallScope

安装前分析多个 Python wheel 会不会写入同一个目标文件。压缩包里的路径不同，不代表安装后不会冲突。

```sh
python -m pip install .
installscope demo --output demo
```

打开 `demo/collision.html` 查看根路径与 `.data/purelib` 最终汇入同一文件的真实证据；`demo/clear.html` 是合法共享目录对照。工具仅依赖 Python 标准库，不安装、导入或执行被检查的包。

```sh
installscope audit a.whl b.whl --platform windows --json result.json --html result.html
```

默认目标路径是报告中明示的虚拟布局，不是读取本机环境得到的结果。可用 `--scheme` 指定五类目标根目录。`--platform` 选择明确的词法等价策略，不模拟宿主机文件系统或特定安装器：

| 平台 | 大小写 | Unicode 目标等价 | 根目录与组件 |
|---|---|---|---|
| `posix` | 敏感 | 不规范化：NFC 与 NFD 不同 | 绝对 POSIX 虚拟根目录；拒绝遍历 |
| `macos` | 敏感 | 规范化为 NFC：等价字形目标冲突 | POSIX 风格根目录；拒绝遍历 |
| `windows` | 保守 Unicode casefold | 不额外规范化 | 仅普通驱动器根目录；混合分隔符统一为 `/`；拒绝 UNC/设备根目录与遍历 |

Windows 组件策略拒绝 `CON`、`PRN`、`AUX`、`NUL`、`COM1..9`、`LPT1..9`、`CONIN$`、`CONOUT$` 及其上标数字设备形式（包括带扩展名的形式），也拒绝 ADS/冒号、末尾点/空格、控制或非法字符，以及超过 **255 个 UTF-16 代码单元**的组件（非 BMP 字符计为两个）。名称直接拒绝，不裁剪或改写。该策略是保守模型，**不是完整的 Win32 安装器/文件系统模拟器**。

wheel 压缩包成员名只允许 `/`；反斜杠和混合分隔符会被拒绝，不会解释为其他分隔符。每份 JSON/HTML 报告的 `scope.platform_policy` 都包含三平台策略和所选虚拟根目录。

## 审计 pip 已解析的依赖选择

在独立且可信的步骤中生成 pip 报告和 wheelhouse，再把两者交给 InstallScope：

```sh
python -m pip install --dry-run --ignore-installed --report pip-report.json \
  --find-links wheelhouse --no-index your-package
installscope audit --pip-report pip-report.json --wheelhouse wheelhouse \
  --platform windows --json result.json --html result.html
```

跨目标 dry-run 必须在审计时显式重复解析目标；pip 报告里的 `environment` 仍然描述运行 pip 的宿主机：

```sh
python -m pip install --dry-run --ignore-installed --only-binary=:all: \
  --python-version 3.10 --platform win_amd64 --implementation cp --abi cp310 \
  --find-links wheelhouse --no-index --report pip-report.json your-package
installscope audit --pip-report pip-report.json --wheelhouse wheelhouse \
  --target-python-version 3.10 --target-platform win_amd64 \
  --platform windows --json result.json --html result.html
```

这些 pip 命令都是可选的外部步骤，InstallScope **从不执行**。分析器只读取本地 JSON 报告和匹配的本地 `.whl`，不解析依赖、不访问索引、不获取报告 URL、不安装包，也不导入或执行包代码。`--pip-report` 与 `--wheelhouse` 必须同时提供，且不能与位置参数 wheel 混用；两个 `--target-*` 选项也必须用于 pip 报告模式。

pip 仍是依赖闭包的解析权威。InstallScope 按 PEP 503 规范化项目名、PEP 440 规范化版本和报告 SHA-256 匹配本地制品。缺失、重复身份、错误版本、不兼容解释器/ABI/平台标签、哈希不一致、重复报告身份、格式错误或超限报告都会得到 **ERROR**。文件名标签只按有效目标环境做保守检查，不替代 pip 的完整平台标签或 libc 机制。

归档检查完成后，报告中的每份 `Requires-Dist` 必须与被检查 wheel 的 METADATA 完全一致；wheel 的无条件依赖也必须出现在报告闭包中。带环境标记的依赖选择仍由 pip 解析器负责。wheelhouse 及其每个已存在的祖先组件都会检查 Windows 重解析点（包括 junction）。`selected_count` 只计入完成归档检查的 wheel；失败或未检查的闭包制品分别使用 `inspection_failed` 或 `not_inspected`，并保持未选中。

JSON 额外提供：

- `pip_report`：报告/wheelhouse 来源、pip 版本、宿主机 `environment`、有效 `target_environment`、调用方/报告 `target_selection` 来源，以及成功检查的选中数量；`resolver_executed` 始终为 false。
- `dependency_closure`：每个报告制品的规范化身份/版本、根依赖或依赖角色、已核验的 `Requires-Dist`、仅作为证据的原始 URL、本地 wheel/状态、SHA-256 和元数据核验结果；URL 从不获取。
- `scheme`：`default` 或 `explicit` 根来源及 `pip_scheme_used: false`；pip 报告不声明目标根目录。
- 清单中的 `scheme_key`、`scheme_source`、`scheme_provenance`：说明 `Root-Is-Purelib` 或 `.data/<category>` 如何选择根目录，并记录平台、类别、根来源和实际虚拟根。

HTML 同样展示依赖闭包和方案来源。Python API 为 `audit_pip_report(report_path, wheelhouse, ...)`，支持现有平台、方案、资源限额以及 `target_python_version`/`target_platform`。默认报告大小上限仍为 2 MiB 元数据上限，可用 `--max-metadata-bytes` 调整。

## 报告输出竞态边界

报告目标必须已有普通父目录。写入前会拒绝符号链接/重解析点父目录以及符号链接或非文件目标；失败时清理临时文件。

POSIX 上 `atomic_write()` 使用 `O_NOFOLLOW` 打开父目录，通过该目录描述符创建和替换报告，并在发布前复核父目录身份。打开后即使父目录路径被重命名，描述符仍指向原目录。Windows 上则用 `CreateFileW` 打开并核验普通非重解析父目录，共享读取/写入但不共享删除；在句柄关闭前，Windows 会拒绝重命名或替换该父目录。临时文件清理也会先打开并核验精确文件身份，再按句柄删除。这锚定了父目录替换边界，但不冒充通用 `dir_fd` 模拟器；宿主无法打开或核验所需句柄时仍失败关闭。

CLEAR=0 仅表示声明的 payload 写入集未发现冲突；CONFLICT=1；ERROR=2。不检查已有环境、安装器生成的入口包装器/pyc、依赖解析、完整 ABI 兼容、带环境标记的依赖选择、CVE 或恶意软件。pip 报告模式会核验本地制品可用性、归档/METADATA 完整性和无条件闭包存在性，但不复现依赖解析。RECORD 一致也不能证明包可信。`.pth` 导入行只记录位置和摘要，不执行、不一律判恶意。

异常输入会停止扫描，避免预算重置后继续消耗；未知 ZIP64 目录等格式明确拒绝。完整范围、限额和测试见[英文文档](README.md)。MIT，AI 辅助实现，尚无 PyPI 发行或真实用户采用声明。

## 快速开始与支持状态

### 问题
把本地 wheel 载荷映射到声明的安装方案，在安装前暴露跨包目标路径冲突。

### 安装
```sh
python -m pip install .
```

### 成功命令
```sh
installscope demo --output demo
```
预期：自生成的 clear 与 collision 对照均被正确分类；退出码 0。

### 故意失败命令
```sh
installscope audit demo/demo_a-1.0-py3-none-any.whl demo/demo_b-1.0-py3-none-any.whl --platform posix
```
预期：两个载荷声明同一目标路径，命令退出码 1。

### 证据与覆盖边界
证据包括真实 ZIP 损坏、重映射冲突、平台策略、合法命名空间、同字节归属、文件/目录前缀、不执行控制、仅使用自生成无害 wheel 的独立 pip oracle、真实离线 pip dry-run 依赖与跨目标报告、依赖/METADATA 不一致控制、归档失败时的选中来源，以及真实 Windows wheelhouse/祖先 junction。CLEAR 只覆盖声明的载荷写入集合，不代表整体环境安全。

### 支持状态
版本 0.1.2 支持 Python 3.10+，仅使用标准库。不声称已发布到 PyPI 或获得广泛安全认证。维护为尽力而为，不提供 SLA。

### 限制
不检查已安装环境、生成的包装器、重写脚本、.pyc 文件、独立依赖解析、完整 ABI/平台标签兼容性、带环境标记的依赖选择、任意安装器副作用或漏洞。pip 报告模式核验 pip 已解析的本地选择和无条件闭包存在性，不自行解析依赖。CRC/RECORD 与 SHA-256 不能证明来源或不存在恶意代码。
