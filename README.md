# AgentProof

AI 辅助开发让“写出改动”越来越便宜，但验证、交接和误操作恢复仍然昂贵。AgentProof 是一个本地优先的窄 MVP：在 AI 动手前保存有界快照，完成后运行显式验收命令、检查交付物、标记敏感路径变化，并生成 JSON + HTML 证据包。

它不会上传项目内容；`.env`、密钥、凭据等默认只记录文件元数据，不读取、哈希或复制内容。恢复默认只预览，只有显式 `--yes` 才覆盖快照中有备份的文件；新增文件永不自动删除。

## 适合谁

- 经常让 Codex、Claude Code、Cursor 等 Agent 直接改项目的独立开发者或小团队。
- 需要在 Agent 交付后拿出“哪些文件变了、哪些检查跑过、交付物是否真的存在”的证据。
- 项目里有 Git 不覆盖的内容（未跟踪文件、非 Git 目录、生成的图片或报告），希望出错时能按文件恢复。

## 功能

| 子命令 | 作用 |
|---|---|
| `snapshot` | 遍历项目，记录每个文件的类型、大小、mtime、权限和 SHA-256；不超过上限的普通文件复制一份备份。敏感文件只记录元数据。 |
| `verify` | 把当前项目与快照对比（新增 / 修改 / 删除 / 敏感路径变化），运行配置里列出的命令，检查交付物，写出 `report.json` 和 `report.html`。 |
| `restore` | 按快照列出恢复计划；加 `--yes` 才写入。可用 `--path` 只恢复指定文件。 |

`verify` 的结论为 PASS 需要三项同时通过：命令检查、交付物检查、敏感路径变化检查。

## 快速开始

要求：Python 3（只用标准库，无第三方依赖）。以下命令在仓库根目录执行。

```bash
python3 agentproof.py --version

# 1. AI 动手前建立基线
python3 agentproof.py snapshot \
  --project /path/to/project \
  --output /path/to/snapshot

# 2. AI 完成后验收
python3 agentproof.py verify \
  --project /path/to/project \
  --baseline /path/to/snapshot \
  --config /path/to/checks.json \
  --output-dir /path/to/report

# 3. 默认只显示恢复计划
python3 agentproof.py restore --project /path/to/project --baseline /path/to/snapshot --path src/app.py

# 明确执行单文件恢复
python3 agentproof.py restore --project /path/to/project --baseline /path/to/snapshot --path src/app.py --yes
```

常用参数：

- `snapshot --max-hash-mb N`（默认 20）：超过该大小的文件不计算 SHA-256，改用大小和 mtime 判断变化。
- `snapshot --max-copy-mb N`（默认 5）：超过该大小的文件不复制备份，因此无法恢复。
- 省略 `--output` 时，快照写到 `<project>/.agentproof/snapshots/<时间戳>/`。快照放在项目内时必须位于排除目录下（如 `.agentproof/`），否则会报错。
- `--project` 默认是当前目录。

退出码：`0` 成功（`verify` 为 PASS）；`1` 参数或输入错误（stderr 输出 JSON 错误）；`2` `verify` 运行完成但结论不是 PASS。

## 验收配置

配置只允许 JSON 中显式列出的命令，不自动猜测并执行项目脚本。示例见 [examples/complaint-radar.json](examples/complaint-radar.json)（它对应另一个项目的目录结构，不能直接在本仓库上运行）。

```json
{
  "commands": [
    {"name": "unit tests", "argv": ["python3", "-m", "unittest"], "cwd": ".", "timeout": 120}
  ],
  "artifacts": [
    {"name": "cover image", "path": "out/cover.png", "min_bytes": 10000,
     "image": {"min_width": 1200, "min_height": 630}},
    {"path": "out/report.md"}
  ],
  "sensitive_patterns": ["config/private/**"]
}
```

- `commands[].argv`：非空字符串列表，直接执行，不经过 shell。`cwd` 相对项目根目录；`timeout` 秒，范围 1 到 1800，默认 120。
- 报告记录退出码、耗时和 stdout/stderr 尾部（最多 4000 字符），常见 token 形式会替换为 `[REDACTED]`。
- `artifacts[]`：检查文件存在、`min_bytes`（默认 1）、可选 `sha256`（64 位小写十六进制），以及 PNG / JPEG / GIF 的最小宽高。
- `sensitive_patterns`：只增加保护规则，不会关闭内置规则。

## 快照与恢复边界

- 内置敏感规则覆盖 `.env*`、`*.key`、`*.pem`、`id_rsa*`、`auth.json`、`credentials*`、`secrets*`、`.ssh/**`、`.aws/credentials`、`.npmrc`。匹配不区分大小写，嵌套的凭据目录也受保护。
- 默认跳过 `.git`、`.agentproof`、`.next`、`.pytest_cache`、`.venv`、`__pycache__`、`build`、`dist`、`node_modules`。
- 敏感文件只记录元数据。交付物检查同样拒绝读取或计算敏感文件的哈希，也拒绝指向敏感文件的符号链接。
- 命名管道等特殊文件只记录元数据，避免快照被阻塞。文件权限变化会计入变更；敏感文件权限变化会让验收失败。
- 恢复预览和执行均校验备份路径、文件类型、大小和 SHA-256。所选文件全部校验通过后，执行模式才开始写入。
- 恢复源和目标路径不允许符号链接。每个文件先写入临时副本并再次校验，再原子替换目标，避免通过硬链接覆盖其他文件。
- 清单和备份必须来自可信的本地快照。SHA-256 可检测备份与清单不符，不能证明同时被篡改的清单与备份可信。
- 多文件恢复不是事务。执行期间如果发生磁盘错误，之前已恢复的文件不会自动撤销；恢复期间应停止其他进程修改相关目录。

## 验证

```bash
python3 -m unittest discover -s tests -v
```

测试只用标准库和临时目录，不需要网络。仓库目前没有 CI 工作流，测试需要在本地运行。

## 目录结构

```text
.
├── agentproof.py                     # 全部实现：快照、对比、验收、HTML 报告、恢复、CLI
├── tests/test_agentproof.py          # unittest 测试
├── examples/complaint-radar.json     # 验收配置示例
├── research/complaint-radar-top10.md # 立项时的需求调研与验证实验设计
├── AGENTS.md                         # 给 AI 协作者的项目规则
├── LICENSE                           # MIT 开源许可证
└── .github/FUNDING.yml
```

## MVP 验收口径

- Git 与非 Git 目录都能建立基线。
- 能发现新增、修改、删除和敏感路径变化。
- 能运行显式命令并记录退出码、耗时与脱敏输出尾部。
- 能验证文件存在、大小、SHA-256 以及 PNG/JPEG/GIF 尺寸。
- 能生成可读 HTML 与机器可读 JSON。
- 能预览或显式恢复有备份的基线文件，且不自动删除新增文件。

## 限制

- 只能恢复快照时已复制备份的普通文件；超过 `--max-copy-mb` 的文件、敏感文件、符号链接不会被恢复。
- 输出脱敏是基于正则的尽力而为，不能保证覆盖所有密钥格式。验收命令本身不要打印机密。
- 报告和快照清单包含项目的绝对路径，对外分享前需要自行处理。
- 版本 0.1.0，单文件实现，没有打包发布到 PyPI。

## 仍未证明

技术验收通过只证明 MVP 能覆盖指定工作流，不等于市场付费需求已经成立。商业门槛是：20 位目标用户触达、5 份真实仓库或失败 diff、3 次发现真实遗漏、1 次付费试跑。调研和实验设计见 [research/complaint-radar-top10.md](research/complaint-radar-top10.md)。

## 许可证

本项目采用 [MIT License](LICENSE) 开源。
