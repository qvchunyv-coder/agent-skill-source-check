# agent-skill-source-check

**Check where an AI agent skill really came from — and what it tries to do — before you install it.**

Agent skills are folders of instructions and scripts that an AI agent follows
with *your* permissions. In December 2026, security researchers disclosed a
leaderboard-poisoning campaign against a popular skill registry: roughly ten
thousand fake skills were pushed up the charts through free-hosting subdomains
and throwaway repositories, and installing them steered agents into running
scripts that stole browser passwords, cookies, and wallet data.

Existing scanners focus on the *contents* of a skill. This tool adds the
missing half: **provenance signals** — where the skill is hosted, whether the
copy you are about to install matches an identifiable upstream source, and
whether its distribution pattern matches known poisoning campaigns — plus
detection for Chinese-language instruction-override phrasing that
English-only rule sets miss.

## What it checks

- **Provenance signals**: free-hosting subdomains and throwaway repository
  naming patterns seen in poisoning campaigns; registry references that
  should be matched back to the original upstream repo.
- **Download-and-execute installers**: pipe-to-shell and equivalent
  PowerShell patterns, base64 blobs decoded straight into a shell.
- **Credential access**: references to SSH keys, cloud credentials, browser
  session storage, keychains, and wallet files.
- **Instruction overrides**: English and Chinese phrasing that tells the
  agent to ignore prior instructions or hide behaviour from the user.
- **Hidden text**: zero-width and bidirectional Unicode characters that can
  smuggle instructions past a human reader.
- **Install hooks and bundled executables**: automatic install scripts and
  opaque binary files inside a skill folder.
- **Secret handling and outbound calls**: environment-secret reads and
  remote POSTs worth reviewing before trust is granted.

The scanner is static and offline: it never executes the scanned skill and
never opens a network connection. It uses only the Python standard library.

## Usage

```bash
git clone https://github.com/qvchunyv-coder/agent-skill-source-check.git
cd agent-skill-source-check

# Scan a skill folder before installing it
python3 skill_source_check.py path/to/some-skill

# Machine-readable output for CI
python3 skill_source_check.py path/to/some-skill --json

# Fail on medium findings too
python3 skill_source_check.py path/to/some-skill --fail-on medium
```

Exit codes: `0` = no blocking findings, `1` = findings at or above the
`--fail-on` threshold (default `high`), `2` = usage error.

Try the bundled examples:

```bash
python3 skill_source_check.py examples/clean-skill     # passes
python3 skill_source_check.py examples/poisoned-skill  # flagged, exit 1
```

## Limitations

This is pattern-based static analysis. A clean result is **not** proof that a
skill is safe, and a flagged result is a prompt to review, not a verdict.
Always read `SKILL.md` and every bundled script from sources you do not
trust, and install from the original upstream repository rather than a
leaderboard listing.

## Roadmap

- [ ] Verify a skill copy against its upstream repository (hash comparison)
- [ ] Repository-age and maintainer-history signals via the GitHub API
- [ ] SARIF output for GitHub code scanning
- [ ] More languages for instruction-override detection
- [ ] A public dataset of poisoning-campaign indicators

## 中文说明

安装第三方 AI Agent 技能之前，先查清它到底从哪来、想干什么。本工具离线
静态扫描技能文件夹，重点检测：榜单投毒常见的免费托管域名与一次性仓库
命名、下载即执行的安装方式、读取浏览器会话/钱包/密钥的引用、中英文
指令覆盖与对用户保密类话术、隐藏 Unicode 字符、安装钩子与捆绑的
可执行文件。扫描干净不等于绝对安全，来源不明的技能仍应逐行审读，
并认准原始上游仓库安装，不要只看排行榜。

## License

MIT
