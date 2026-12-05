#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_ONLY=""
NOTES_OUT=""
REPO="${BP_RELEASE_REPO:-noticeping/browser-platform}"
TAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest-only)
      MANIFEST_ONLY="${2:-}"
      shift 2
      ;;
    --release-notes)
      NOTES_OUT="${2:-}"
      shift 2
      ;;
    --repo)
      REPO="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--repo owner/repo] [--manifest-only out.json] [--release-notes out.md] <tag>" >&2
      exit 0
      ;;
    *)
      TAG="$1"
      shift
      ;;
  esac
done

TAG="${TAG:-$(tr -d '[:space:]' < "${ROOT_DIR}/VERSION")}"
if [[ -z "${TAG}" ]]; then
  echo "missing release tag" >&2
  exit 1
fi

python3 - "${ROOT_DIR}" "${REPO}" "${TAG}" "${MANIFEST_ONLY}" "${NOTES_OUT}" <<'PY'
import json
import os
import re
import subprocess
import sys
import urllib.request

root_dir, repo, tag, manifest_only, notes_out = sys.argv[1:6]
owner = repo.split("/", 1)[0].lower()
token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("BP_GITHUB_TOKEN") or ""

IMAGE_SPECS = [
    ("bp-center", "bp-center", ""),
    ("bp-node", "bp-node", ""),
    ("bp-relay", "bp-relay", ""),
    ("bp-worker:xvnc", "bp-worker", "xvnc"),
    ("bp-worker:selkies", "bp-worker", "selkies"),
    ("bp-node-aio:xvnc", "bp-node-aio", "xvnc"),
    ("bp-node-aio:selkies", "bp-node-aio", "selkies"),
]

ARCHIVE_ORDER = [
    "bp-center-linux-amd64.tar.gz",
    "bp-center-linux-arm64.tar.gz",
    "bp-center-darwin-arm64.tar.gz",
    "bp-center-darwin-amd64.tar.gz",
    "bp-center-windows-amd64.tar.gz",
    "bp-node-linux-amd64.tar.gz",
    "bp-node-linux-arm64.tar.gz",
    "bp-node-darwin-arm64.tar.gz",
    "bp-node-darwin-amd64.tar.gz",
    "bp-node-windows-amd64.tar.gz",
    "bp-docker-bins-linux-amd64.tar.gz",
    "bp-docker-bins-linux-arm64.tar.gz",
]

NODE_IMPACT_PREFIXES = (
    "v3/cmd/bp-node/",
    "v3/cmd/bp-display/",
    "v3/cmd/bp-selkies/",
    "v3/internal/node",
    "v3/internal/engines/",
    "v3/internal/capsule/",
    "v3/internal/localrelay/",
    "v3/internal/viewwidget/",
    "v3/internal/osutil/",
    "v3/internal/sqlstore/",
    "v3/internal/fptemplates/",
    "v3/internal/displayauth/",
    "v3/internal/backupsink/",
    "v3/internal/selfupdate/updater.go",
    "v3/internal/selfupdate/env.go",
    "v3/internal/selfupdate/reexec_",
    "scripts/install-node.sh",
    "v3/Dockerfile.node",
)

WORKER_IMPACT_PREFIXES = (
    "v3/cmd/bp-worker/",
    "v3/cmd/bp-relay/",
    "v3/Dockerfile.worker",
    "v3/Dockerfile.relay",
    "v3/Dockerfile.node-aio",
)


def http_json(url: str, headers: dict[str, str]) -> dict:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_archives() -> dict[str, int]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "bp-sync-release-sizes"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    rel = http_json(f"https://api.github.com/repos/{repo}/releases/tags/{tag}", headers)
    found: dict[str, int] = {}
    for asset in rel.get("assets", []):
        name = asset.get("name", "")
        size = int(asset.get("size", 0))
        if name.endswith(".tar.gz") and size > 0:
            found[name] = size
    ordered: dict[str, int] = {}
    for name in ARCHIVE_ORDER:
        if name in found:
            ordered[name] = found[name]
    for name in sorted(found):
        if name not in ordered:
            ordered[name] = found[name]
    return ordered


def fetch_image_arch_sizes(image_repo: str, suffix: str) -> dict[str, int]:
    img_tag = f"{tag}-{suffix}" if suffix else tag
    tok = http_json(
        f"https://ghcr.io/token?scope=repository:{owner}/{image_repo}:pull",
        {"User-Agent": "bp-sync-release-sizes"},
    )["token"]
    index = http_json(
        f"https://ghcr.io/v2/{owner}/{image_repo}/manifests/{img_tag}",
        {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json",
            "User-Agent": "bp-sync-release-sizes",
        },
    )
    sizes: dict[str, int] = {}
    for item in index.get("manifests", []):
        plat = item.get("platform") or {}
        if plat.get("os") != "linux":
            continue
        arch = plat.get("architecture", "")
        if arch not in ("amd64", "arm64"):
            continue
        digest = item.get("digest", "")
        if not digest:
            continue
        manifest = http_json(
            f"https://ghcr.io/v2/{owner}/{image_repo}/manifests/{digest}",
            {
                "Authorization": f"Bearer {tok}",
                "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
                "User-Agent": "bp-sync-release-sizes",
            },
        )
        total = sum(int(layer.get("size", 0)) for layer in manifest.get("layers", []))
        if total > 0:
            sizes[arch] = total
    return sizes


def fmt_mib(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "—"
    return f"{num_bytes / (1024 * 1024):.1f} MiB"


def git_lines(*args: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", root_dir, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def find_previous_tag(target_tag: str) -> str:
    tags = [t for t in git_lines("tag", "--list", "--sort=-v:refname", "v*") if "-archive" not in t]
    if target_tag in tags:
        idx = tags.index(target_tag)
        if idx + 1 < len(tags):
            return tags[idx + 1]
        return ""
    return tags[0] if tags else ""


def read_tag_notes(target_tag: str) -> str:
    obj_type = git_lines("cat-file", "-t", f"refs/tags/{target_tag}")
    if not obj_type or obj_type[0] != "tag":
        return ""
    proc = subprocess.run(
        ["git", "-C", root_dir, "for-each-ref", "--format=%(contents)", f"refs/tags/{target_tag}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    raw_lines = [line.rstrip() for line in proc.stdout.replace("\r\n", "\n").splitlines()]
    while raw_lines and not raw_lines[0].strip():
        raw_lines.pop(0)
    if raw_lines and re.match(rf"^(Release\s+)?{re.escape(target_tag)}\s*$", raw_lines[0].strip(), re.I):
        raw_lines.pop(0)
    while raw_lines and not raw_lines[0].strip():
        raw_lines.pop(0)
    while raw_lines and not raw_lines[-1].strip():
        raw_lines.pop()
    return "\n".join(raw_lines)


def build_release_notes(archives: dict[str, int], images: dict[str, dict[str, int]]) -> str:
    prev_tag = find_previous_tag(tag)
    ref_target = tag if git_lines("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}") else "HEAD"
    rev_range = f"{prev_tag}..{ref_target}" if prev_tag else ref_target
    changed_files = git_lines("diff", "--name-only", prev_tag, ref_target) if prev_tag else []
    commits = git_lines("log", "--no-merges", "--format=%h %s", rev_range)

    touches_node = any(
        any(path.startswith(prefix) for prefix in NODE_IMPACT_PREFIXES)
        for path in changed_files
    )
    touches_worker = any(
        any(path.startswith(prefix) for prefix in WORKER_IMPACT_PREFIXES)
        for path in changed_files
    )
    if touches_node and touches_worker:
        upgrade_tip = "需同步升级 `bp-center`、`bp-node` 及容器底座镜像（Docker DooD / AIO 节点请一并更新镜像）。"
    elif touches_node:
        upgrade_tip = "需同步升级 `bp-center` 与 `bp-node`（建议按「先升中心 → 再升边缘节点」顺序执行）。"
    elif touches_worker:
        upgrade_tip = "需升级 `bp-center` 并更新节点容器底座镜像（`bp-worker` / `bp-relay` / `bp-node-aio`）。"
    else:
        upgrade_tip = "本版本为纯管理中心改动，**仅需升级 `bp-center`**，各在线 `bp-node` 与容器底座镜像无需变更。"

    groups: dict[str, list[str]] = {
        "feat": [],
        "fix": [],
        "ui": [],
        "other": [],
    }
    for entry in commits:
        parts = entry.split(" ", 1)
        if len(parts) != 2:
            continue
        sha, subject = parts
        if re.match(r"^chore:\s*(bump VERSION|升级\s*VERSION)\b", subject, re.I):
            continue
        lower = subject.lower()
        line = f"- {subject} (`{sha}`)"
        if lower.startswith("feat"):
            groups["feat"].append(line)
        elif lower.startswith("fix"):
            groups["fix"].append(line)
        elif lower.startswith("ui"):
            groups["ui"].append(line)
        else:
            groups["other"].append(line)

    def img(key: str, arch: str) -> int:
        return int(images.get(key, {}).get(arch, 0))

    def arc(name: str) -> int:
        return int(archives.get(name, 0))

    dood_xvnc_amd64 = img("bp-node", "amd64") + img("bp-relay", "amd64") + img("bp-worker:xvnc", "amd64")
    dood_selkies_amd64 = img("bp-node", "amd64") + img("bp-relay", "amd64") + img("bp-worker:selkies", "amd64")

    lines = [
        f"> **升级建议**：{upgrade_tip}",
        "",
    ]
    tag_notes = read_tag_notes(tag)
    if tag_notes:
        if not any(line.lstrip().startswith("#") for line in tag_notes.splitlines()):
            lines.append("### 更新内容")
        lines.append(tag_notes)
        lines.append("")
    else:
        section_titles = [
            ("feat", "### 新功能"),
            ("fix", "### 问题修复"),
            ("ui", "### 界面与交互优化"),
            ("other", "### 其他改动"),
        ]
        any_commit = False
        for key, title in section_titles:
            if groups[key]:
                any_commit = True
                lines.append(title)
                lines.extend(groups[key])
                lines.append("")
        if not any_commit:
            lines.append("### 变更说明")
            lines.append(f"- 维护与版本发布（{tag}）")
            lines.append("")

    lines.extend([
        "<details>",
        "<summary>本版程序包与镜像体积速览（压缩下载）</summary>",
        "",
        "| 组件 / 形态 | `amd64` | `arm64` |",
        "| :--- | :---: | :---: |",
        f"| 管理中心 `bp-center`（Linux 原生 / 镜像） | `{fmt_mib(arc('bp-center-linux-amd64.tar.gz'))}` / `{fmt_mib(img('bp-center', 'amd64'))}` | `{fmt_mib(arc('bp-center-linux-arm64.tar.gz'))}` / `{fmt_mib(img('bp-center', 'arm64'))}` |",
        f"| 节点 `bp-node` Linux 原生（纯跳板仅需单文件） | `{fmt_mib(arc('bp-node-linux-amd64.tar.gz'))}` | `{fmt_mib(arc('bp-node-linux-arm64.tar.gz'))}` |",
        f"| 节点 macOS / Windows 原生桌面 | `{fmt_mib(arc('bp-node-darwin-amd64.tar.gz'))}` / `{fmt_mib(arc('bp-node-windows-amd64.tar.gz'))}` | `{fmt_mib(arc('bp-node-darwin-arm64.tar.gz'))}` / — |",
        f"| 节点 AIO 单容器（`xvnc` / `selkies`） | `{fmt_mib(img('bp-node-aio:xvnc', 'amd64'))}` / `{fmt_mib(img('bp-node-aio:selkies', 'amd64'))}` | `{fmt_mib(img('bp-node-aio:xvnc', 'arm64'))}` / `{fmt_mib(img('bp-node-aio:selkies', 'arm64'))}` |",
        f"| 节点 Docker DooD 三镜像合计（`xvnc` / `selkies`） | `{fmt_mib(dood_xvnc_amd64)}` / `{fmt_mib(dood_selkies_amd64)}` | `{fmt_mib(img('bp-node', 'arm64') + img('bp-relay', 'arm64') + img('bp-worker:xvnc', 'arm64'))}` / `{fmt_mib(img('bp-node', 'arm64') + img('bp-relay', 'arm64') + img('bp-worker:selkies', 'arm64'))}` |",
        "",
        "</details>",
        "",
    ])
    if prev_tag:
        lines.append(f"**完整代码对比**：https://github.com/{repo}/compare/{prev_tag}...{tag}")
    return "\n".join(lines).strip() + "\n"


archives = fetch_archives()
images: dict[str, dict[str, int]] = {}
for key, img_repo, suffix in IMAGE_SPECS:
    images[key] = fetch_image_arch_sizes(img_repo, suffix)

payload = {
    "version": tag,
    "archives": archives,
    "images": images,
}
encoded = json.dumps(payload, indent=2) + "\n"

if notes_out:
    notes_text = build_release_notes(archives, images)
    os.makedirs(os.path.dirname(os.path.abspath(notes_out)), exist_ok=True)
    with open(notes_out, "w", encoding="utf-8") as fh:
        fh.write(notes_text)
    print(f"wrote {notes_out} ({tag})")

if manifest_only:
    os.makedirs(os.path.dirname(os.path.abspath(manifest_only)), exist_ok=True)
    with open(manifest_only, "w", encoding="utf-8") as fh:
        fh.write(encoded)
    print(f"wrote {manifest_only} ({tag}, {len(archives)} archives, {len(images)} images)")
    sys.exit(0)

if notes_out and not manifest_only:
    sys.exit(0)

embed_path = os.path.join(root_dir, "v3", "internal", "selfupdate", "release_sizes.json")
with open(embed_path, "w", encoding="utf-8") as fh:
    fh.write(encoded)

def img(key: str, arch: str) -> int:
    return int(images.get(key, {}).get(arch, 0))

def arc(name: str) -> int:
    return int(archives.get(name, 0))

dood_xvnc_amd64 = img("bp-node", "amd64") + img("bp-relay", "amd64") + img("bp-worker:xvnc", "amd64")
dood_xvnc_arm64 = img("bp-node", "arm64") + img("bp-relay", "arm64") + img("bp-worker:xvnc", "arm64")
dood_selkies_amd64 = img("bp-node", "amd64") + img("bp-relay", "amd64") + img("bp-worker:selkies", "amd64")
dood_selkies_arm64 = img("bp-node", "arm64") + img("bp-relay", "arm64") + img("bp-worker:selkies", "arm64")

section = f"""<!-- BEGIN:AUTO_PACKAGE_SIZES -->
## 一、当前正式版本实测程序包体积（`{tag}`）

### 1.1 中心端（`bp-center`）

| 部署方式 | 架构 / 平台 | 制品 / 镜像名称 | 压缩下载体积 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| 原生静态二进制 | Linux `amd64` | `bp-center-linux-amd64.tar.gz` | `{fmt_mib(arc('bp-center-linux-amd64.tar.gz'))}` | 单二进制含全部内嵌 UI，空载 RSS 约 31 MiB |
| 原生静态二进制 | Linux `arm64` | `bp-center-linux-arm64.tar.gz` | `{fmt_mib(arc('bp-center-linux-arm64.tar.gz'))}` | 单二进制含全部内嵌 UI |
| 原生静态二进制 | macOS `arm64` / `amd64` | `bp-center-darwin-{{arm64,amd64}}.tar.gz` | `{fmt_mib(arc('bp-center-darwin-arm64.tar.gz'))}` / `{fmt_mib(arc('bp-center-darwin-amd64.tar.gz'))}` | 免容器本机单二进制 |
| 原生静态二进制 | Windows `amd64` | `bp-center-windows-amd64.tar.gz` | `{fmt_mib(arc('bp-center-windows-amd64.tar.gz'))}` | 免容器单可执行文件 `bp-center.exe` |
| Docker 镜像 | Linux `amd64` / `arm64` | `ghcr.io/{owner}/bp-center:{tag}` | `{fmt_mib(img('bp-center', 'amd64'))}` / `{fmt_mib(img('bp-center', 'arm64'))}` | 纯静态二进制极简容器 |

### 1.2 执行节点（`bp-node`）按部署方式对比

> 浏览器内核（`Chromix` / `Camoufox`）均按需外置安装于宿主机数据目录 `<dir>/engines/`，**不包含在任何程序包或容器镜像中**。

| 部署方式 | 显示驱动 / 形态 | 架构 / 平台 | 制品 / 镜像清单 | 压缩下载体积（合计） | 说明 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Linux 原生（`native`）** | `xvnc` / `selkies` / 纯跳板 | Linux `amd64` / `arm64` | `bp-node-linux-{{amd64,arm64}}.tar.gz` | **`{fmt_mib(arc('bp-node-linux-amd64.tar.gz'))}`** / **`{fmt_mib(arc('bp-node-linux-arm64.tar.gz'))}`** | 含 `bp-node`、`bp-display`、`bp-selkies` 与 `install-node.sh`；纯跳板仅需 `bp-node` 单文件（空载 RSS 约 26 MiB） |
| **macOS 原生桌面** | `direct` 免容器 | macOS `arm64` / `amd64` | `bp-node-darwin-{{arm64,amd64}}.tar.gz` | **`{fmt_mib(arc('bp-node-darwin-arm64.tar.gz'))}`** / **`{fmt_mib(arc('bp-node-darwin-amd64.tar.gz'))}`** | 仅含 `bp-node` 单二进制，本机弹窗直跑 |
| **Windows 原生桌面** | `direct` 免容器 | Windows `amd64` | `bp-node-windows-amd64.tar.gz` | **`{fmt_mib(arc('bp-node-windows-amd64.tar.gz'))}`** | 仅含 `bp-node.exe`，交互桌面直跑 |
| **AIO 单容器（`aio`）** | `xvnc`（TigerVNC / noVNC） | Linux `amd64` / `arm64` | `ghcr.io/{owner}/bp-node-aio:{tag}-xvnc` | **`{fmt_mib(img('bp-node-aio:xvnc', 'amd64'))}`** / **`{fmt_mib(img('bp-node-aio:xvnc', 'arm64'))}`** | 免挂 `docker.sock`，内置节点进程 + X11/GTK/中文字体 + TigerVNC |
| **AIO 单容器（`aio`）** | `selkies`（Selkies 2.2） | Linux `amd64` / `arm64` | `ghcr.io/{owner}/bp-node-aio:{tag}-selkies` | **`{fmt_mib(img('bp-node-aio:selkies', 'amd64'))}`** / **`{fmt_mib(img('bp-node-aio:selkies', 'arm64'))}`** | 免挂 `docker.sock`，内置节点进程 + Selkies WebCodecs + PulseAudio |
| **Docker 兄弟容器（`docker` DooD）** | `xvnc`（Tier 1 强隔离） | Linux `amd64` / `arm64` | `bp-node` (`{fmt_mib(img('bp-node', 'amd64'))}`/`{fmt_mib(img('bp-node', 'arm64'))}`) + `bp-relay` (`{fmt_mib(img('bp-relay', 'amd64'))}`/`{fmt_mib(img('bp-relay', 'arm64'))}`) + `bp-worker:xvnc` (`{fmt_mib(img('bp-worker:xvnc', 'amd64'))}`/`{fmt_mib(img('bp-worker:xvnc', 'arm64'))}`) | **`{fmt_mib(dood_xvnc_amd64)}`** / **`{fmt_mib(dood_xvnc_arm64)}`** | 首次拉取三镜像，支持热认领与每实例独立内网 |
| **Docker 兄弟容器（`docker` DooD）** | `selkies`（Tier 1 强隔离） | Linux `amd64` / `arm64` | `bp-node` (`{fmt_mib(img('bp-node', 'amd64'))}`/`{fmt_mib(img('bp-node', 'arm64'))}`) + `bp-relay` (`{fmt_mib(img('bp-relay', 'amd64'))}`/`{fmt_mib(img('bp-relay', 'arm64'))}`) + `bp-worker:selkies` (`{fmt_mib(img('bp-worker:selkies', 'amd64'))}`/`{fmt_mib(img('bp-worker:selkies', 'arm64'))}`) | **`{fmt_mib(dood_selkies_amd64)}`** / **`{fmt_mib(dood_selkies_arm64)}`** | 首次拉取三镜像，支持热认领与每实例独立内网 |
| **纯跳板容器（轻量）** | 无显示驱动（`--backend native`） | Linux `amd64` / `arm64` | `ghcr.io/{owner}/bp-node:{tag}` | **`{fmt_mib(img('bp-node', 'amd64'))}`** / **`{fmt_mib(img('bp-node', 'arm64'))}`** | 无需挂 `docker.sock`、无需拉 `aio`/`worker` |
<!-- END:AUTO_PACKAGE_SIZES -->"""

doc_path = os.path.join(root_dir, "docs", "packages-and-sizing.md")
with open(doc_path, "r", encoding="utf-8") as fh:
    doc = fh.read()
updated, count = re.subn(
    r"<!-- BEGIN:AUTO_PACKAGE_SIZES -->.*?<!-- END:AUTO_PACKAGE_SIZES -->",
    section,
    doc,
    count=1,
    flags=re.S,
)
if count != 1:
    raise SystemExit("missing AUTO_PACKAGE_SIZES markers in docs/packages-and-sizing.md")
with open(doc_path, "w", encoding="utf-8") as fh:
    fh.write(updated)
print(f"synced {tag}: {embed_path} & {doc_path}")
PY
