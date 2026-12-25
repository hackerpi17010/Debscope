#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Debscope：区分“系统原生 / 用户安装 / 用户依赖”，并单独管理用户 DEB 库。

使用系统自带的 GTK 3（PyGObject），不依赖额外 Python 包。
普通启动进入图形界面；带 --privileged-op 启动时作为 pkexec 后端的提权入口。
"""

from __future__ import annotations

import gzip
import hashlib
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Optional

APP_NAME = "Debscope"
APP_VERSION = "1.0.2"
PRIV_FLAG = "--privileged-op"
LIBRARY_ENV = "DEBSCOPE_LIBRARY"

INITIAL_STATUS_CANDIDATES = (
    Path("/var/log/installer/initial-status.gz"),
    Path("/var/log/installer/initial-status"),
)
EXTENDED_STATES_PATH = Path("/var/lib/apt/extended_states")
APT_HISTORY_DIR = Path("/var/log/apt")

GROUP_LABELS = {
    "system": "系统原生",
    "user": "用户安装",
    "auto": "用户依赖",
    "residual": "配置残留",
    "unknown": "未确定",
}
GROUP_ICONS = {
    "all": "view-list-symbolic",
    "user": "system-software-install-symbolic",
    "auto": "insert-link-symbolic",
    "system": "applications-system-symbolic",
    "residual": "user-trash-symbolic",
    "unknown": "dialog-question-symbolic",
}
FILTERS = [
    ("all", "全部已安装"),
    ("user", "用户手动安装"),
    ("auto", "用户依赖（自动）"),
    ("system", "系统原生"),
    ("residual", "配置残留"),
    ("unknown", "未确定"),
]
CONFIDENCE_LABELS = {"high": "高", "medium": "中", "low": "低"}

PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]*(?::[a-z0-9][a-z0-9+.\-]*)?$")
VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9.+:~\-]*$")
_HISTORY_PKG_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9+.\-]*)(?::[A-Za-z0-9\-]+)? \([^)]*\)"
)


class DebManagerError(RuntimeError):
    """面向用户的可读错误。"""


class PrivilegedRequestError(ValueError):
    """提权后端拒绝执行非法请求。"""


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------


def find_tool(name: str) -> Optional[str]:
    for directory in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"):
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(name)


def require_tool(name: str) -> str:
    path = find_tool(name)
    if not path:
        raise DebManagerError(f"缺少必要命令：{name}")
    return path


def _run(argv: list[str], timeout: int = 60, env: Optional[dict[str, str]] = None) -> str:
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise DebManagerError(f"找不到命令：{argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise DebManagerError(f"命令执行超时：{os.path.basename(argv[0])}") from exc
    except OSError as exc:
        raise DebManagerError(f"无法执行 {argv[0]}：{exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        detail = detail.splitlines()[-1] if detail else f"退出码 {proc.returncode}"
        raise DebManagerError(f"{os.path.basename(argv[0])} 执行失败：{detail}")
    return proc.stdout


def human_size(num_bytes: float) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TB"


def shorten_middle(text: str, limit: int = 160) -> str:
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    head = (limit - 1) // 2
    tail = limit - 1 - head
    return text[:head] + "…" + text[-tail:]


def library_dir() -> Path:
    override = os.environ.get(LIBRARY_ENV)
    if override:
        return Path(override).expanduser().absolute()
    base = os.environ.get("XDG_DATA_HOME")
    base_path = Path(base).expanduser() if base else Path.home() / ".local" / "share"
    return base_path / "debscope" / "debs"


def simulation_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update({"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"})
    return env


def privileged_env() -> dict[str, str]:
    return {
        "DEBIAN_FRONTEND": "noninteractive",
        "APT_LISTCHANGES_FRONTEND": "none",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
    }


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------


@dataclass
class HistoryEvent:
    kind: str  # install / upgrade
    when: str = ""
    commandline: str = ""
    requested_by: str = ""

    def summary(self) -> str:
        action = "安装" if self.kind == "install" else "升级"
        when = " ".join(self.when.split())
        if len(when) > 16:
            when = when[:16]
        source = self.commandline or (
            f"请求者 {self.requested_by}" if self.requested_by else ""
        )
        text = f"{action} · {when}" if when else action
        if source:
            text += " · " + shorten_middle(source, 110)
        return text


@dataclass
class PackageRecord:
    key: str
    name: str
    version: str
    arch: str
    priority: str
    section: str
    size_kb: int
    status_abbrev: str
    status_text: str
    essential: bool
    summary: str
    maintainer: str
    depends: str
    homepage: str
    source_pkg: str
    source_version: str
    is_installed: bool = False
    is_residual: bool = False
    is_held: bool = False
    manual: bool = False
    group: str = "unknown"
    reason: str = ""
    confidence: str = "low"
    history: Optional[HistoryEvent] = None


@dataclass
class SystemContext:
    has_initial: bool = False
    initial_pairs: set[tuple[str, str]] = field(default_factory=set)
    initial_noarch: set[str] = field(default_factory=set)
    initial_source: Optional[str] = None
    initial_count: int = 0
    manual_known: bool = False
    manual_source: str = ""
    manual: set[str] = field(default_factory=set)
    install_history: dict[str, HistoryEvent] = field(default_factory=dict)
    history_files: int = 0
    warnings: list[str] = field(default_factory=list)

    def in_initial(self, pkg: PackageRecord) -> bool:
        if not self.has_initial:
            return False
        return (pkg.name, pkg.arch) in self.initial_pairs or pkg.name in self.initial_noarch

    def is_manual(self, pkg: PackageRecord) -> bool:
        return (
            pkg.key in self.manual
            or pkg.name in self.manual
            or f"{pkg.name}:{pkg.arch}" in self.manual
        )


@dataclass
class DebFile:
    path: str
    filename: str
    size: int
    package: str = ""
    version: str = ""
    arch: str = ""
    summary: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def valid(self) -> bool:
        return not self.error and bool(self.package and self.version)


# ---------------------------------------------------------------------------
# 解析：dpkg 状态、安装器基线、apt 标记与历史
# ---------------------------------------------------------------------------


PACKAGE_QUERY_FIELDS = [
    "${Package}",
    "${binary:Package}",
    "${Version}",
    "${Architecture}",
    "${Priority}",
    "${Section}",
    "${Installed-Size}",
    "${db:Status-Abbrev}",
    "${Status}",
    "${Essential}",
    "${binary:Summary}",
    "${Maintainer}",
    "${Depends}",
    "${Homepage}",
    "${source:Package}",
    "${source:Version}",
]
PACKAGE_QUERY_FORMAT = "\x1f".join(PACKAGE_QUERY_FIELDS) + "\n"


def parse_dpkg_rows(text: str) -> list[PackageRecord]:
    records: list[PackageRecord] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\x1f")
        if len(parts) != len(PACKAGE_QUERY_FIELDS):
            raise DebManagerError(f"dpkg-query 输出格式异常（字段数 {len(parts)}）")
        (
            name,
            key,
            version,
            arch,
            priority,
            section,
            size_text,
            status_abbrev,
            status_text,
            essential,
            summary,
            maintainer,
            depends,
            homepage,
            source_pkg,
            source_version,
        ) = parts
        words = status_text.split()
        want = words[0] if words else ""
        state = words[2] if len(words) >= 3 else ""
        is_residual = state == "config-files"
        is_installed = want in ("install", "hold") and state not in (
            "config-files",
            "not-installed",
        )
        if not (is_installed or is_residual):
            continue
        try:
            size_kb = int(size_text.strip() or "0")
        except ValueError:
            size_kb = 0
        records.append(
            PackageRecord(
                key=key.strip(),
                name=name.strip(),
                version=version.strip(),
                arch=arch.strip(),
                priority=priority.strip(),
                section=section.strip(),
                size_kb=size_kb,
                status_abbrev=status_abbrev.strip(),
                status_text=status_text.strip(),
                essential=essential.strip().lower() in ("yes", "true", "1"),
                summary=summary.strip(),
                maintainer=maintainer.strip(),
                depends=depends.strip(),
                homepage=homepage.strip(),
                source_pkg=source_pkg.strip(),
                source_version=source_version.strip(),
                is_installed=is_installed,
                is_residual=is_residual,
                is_held=(want == "hold"),
            )
        )
    return records


def load_installed_packages() -> list[PackageRecord]:
    out = _run(
        [require_tool("dpkg-query"), "-W", "-f", PACKAGE_QUERY_FORMAT],
        timeout=90,
    )
    return parse_dpkg_rows(out)


def parse_initial_status(text: str) -> tuple[set[tuple[str, str]], set[str]]:
    pairs: set[tuple[str, str]] = set()
    noarch: set[str] = set()
    for block in re.split(r"\n\s*\n", text):
        pkg = None
        arch = None
        for line in block.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Architecture:"):
                arch = line.split(":", 1)[1].strip()
        if not pkg:
            continue
        if arch:
            pairs.add((pkg, arch))
        else:
            noarch.add(pkg)
    return pairs, noarch


def parse_extended_states(text: str) -> set[str]:
    auto: set[str] = set()
    for block in re.split(r"\n\s*\n", text):
        pkg = None
        is_auto = False
        for line in block.splitlines():
            if line.startswith("Package:"):
                pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Auto-Installed:"):
                is_auto = line.split(":", 1)[1].strip() == "1"
        if pkg and is_auto:
            auto.add(pkg)
    return auto


def parse_apt_mark_output(text: str) -> set[str]:
    return {line.strip() for line in text.splitlines() if line.strip()}


def parse_apt_history_text(text: str) -> dict[str, HistoryEvent]:
    events: dict[str, HistoryEvent] = {}
    current: dict[str, str] = {}
    last_key: Optional[str] = None

    def flush() -> None:
        if not current:
            return
        start = current.get("Start-Date", "")
        commandline = current.get("Commandline", "")
        requested_by = current.get("Requested-By", "")
        for field_name, kind in (("Install", "install"), ("Upgrade", "upgrade")):
            value = current.get(field_name, "")
            for name in _HISTORY_PKG_RE.findall(value):
                events[name] = HistoryEvent(kind, start, commandline, requested_by)

    for raw in text.splitlines():
        if not raw.strip():
            flush()
            current = {}
            last_key = None
            continue
        if raw[0] in " \t" and last_key:
            current[last_key] = (current.get(last_key, "") + " " + raw.strip()).strip()
        elif ":" in raw:
            key, value = raw.split(":", 1)
            last_key = key.strip()
            current[last_key] = value.strip()
    flush()
    return events


def load_initial_baseline(ctx: SystemContext) -> None:
    for path in INITIAL_STATUS_CANDIDATES:
        if not path.is_file():
            continue
        try:
            if path.suffix == ".gz":
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            else:
                text = path.read_text(encoding="utf-8", errors="replace")
            pairs, noarch = parse_initial_status(text)
        except (OSError, EOFError) as exc:
            ctx.warnings.append(f"读取初始清单失败（{path}）：{exc}")
            continue
        if pairs or noarch:
            ctx.initial_pairs = pairs
            ctx.initial_noarch = noarch
            ctx.initial_count = len(pairs) + len(noarch)
            ctx.initial_source = str(path)
            ctx.has_initial = True
            return


def load_system_context(packages: list[PackageRecord]) -> SystemContext:
    ctx = SystemContext()
    load_initial_baseline(ctx)
    if not ctx.has_initial:
        ctx.warnings.append(
            "未找到安装器初始清单（/var/log/installer/initial-status*），"
            "系统/用户分类改用启发式判断。"
        )

    try:
        out = _run([require_tool("apt-mark"), "showmanual"], timeout=30)
        ctx.manual = parse_apt_mark_output(out)
        ctx.manual_known = True
        ctx.manual_source = "apt-mark showmanual"
    except DebManagerError as exc:
        ctx.warnings.append(f"读取 apt 手动标记失败：{exc}")
        try:
            auto = parse_extended_states(
                EXTENDED_STATES_PATH.read_text(encoding="utf-8", errors="replace")
            )
            ctx.manual = {p.name for p in packages if p.is_installed} - auto
            ctx.manual_known = True
            ctx.manual_source = "/var/lib/apt/extended_states"
            ctx.warnings.append(
                "已改用 /var/lib/apt/extended_states 推断手动/自动标记，"
                "分类置信度可能下降。"
            )
        except OSError as exc2:
            ctx.warnings.append(f"读取 extended_states 失败：{exc2}")

    try:
        files = sorted(
            APT_HISTORY_DIR.glob("history.log*"), key=lambda p: p.stat().st_mtime
        )
    except OSError as exc:
        files = []
        ctx.warnings.append(f"无法枚举 apt 历史日志：{exc}")
    for path in files:
        try:
            if path.suffix == ".gz":
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            else:
                text = path.read_text(encoding="utf-8", errors="replace")
            ctx.install_history.update(parse_apt_history_text(text))
            ctx.history_files += 1
        except (OSError, EOFError) as exc:
            ctx.warnings.append(f"读取 apt 历史日志失败（{path.name}）：{exc}")
    return ctx


def classify_package(pkg: PackageRecord, ctx: SystemContext) -> None:
    if pkg.is_residual:
        pkg.group = "residual"
        pkg.reason = "dpkg 状态为 config-files：软件已卸载，仅保留配置文件"
        pkg.confidence = "high"
        return
    if not pkg.is_installed:
        pkg.group = "unknown"
        pkg.reason = "包未处于已安装状态"
        pkg.confidence = "low"
        return

    in_initial = ctx.in_initial(pkg)
    manual: Optional[bool] = ctx.is_manual(pkg) if ctx.manual_known else None
    hist = ctx.install_history.get(pkg.name)
    has_install_hist = bool(hist and hist.kind == "install")
    base_priority = pkg.essential or pkg.priority in ("required", "important")

    if ctx.has_initial:
        if in_initial:
            pkg.group = "system"
            pkg.reason = "位于安装器初始清单（安装系统时已存在）"
            pkg.confidence = "high"
        elif manual is True:
            pkg.group = "user"
            pkg.reason = "不在安装器初始清单；apt-mark 当前标记为手动安装"
            pkg.confidence = "high"
        elif manual is False:
            pkg.group = "auto"
            pkg.reason = "不在安装器初始清单；当前标记为自动安装（通常由其他包拉入）"
            pkg.confidence = "high"
        elif base_priority:
            pkg.group = "system"
            pkg.reason = "不在初始清单；无法读手动/自动标记，按基础优先级推断为系统包"
            pkg.confidence = "low"
        else:
            pkg.group = "user"
            pkg.reason = "不在初始清单；无法读手动/自动标记，暂归为用户安装"
            pkg.confidence = "low"
        return

    # 缺少初始清单时的保守推断
    if pkg.essential or pkg.priority == "required":
        pkg.group = "system"
        pkg.reason = "未找到初始清单；Essential/required 基础包"
        pkg.confidence = "high"
    elif manual is True:
        if has_install_hist:
            pkg.group = "user"
            pkg.reason = "未找到初始清单；手动标记且存在安装历史记录"
            pkg.confidence = "medium"
        elif pkg.priority == "important":
            pkg.group = "system"
            pkg.reason = "未找到初始清单；important 优先级且无安装历史，推断为系统包"
            pkg.confidence = "low"
        else:
            pkg.group = "unknown"
            pkg.reason = "未找到初始清单与安装历史，无法判断预装或用户安装"
            pkg.confidence = "low"
    elif manual is False:
        if has_install_hist:
            pkg.group = "auto"
            pkg.reason = "未找到初始清单；自动标记且存在安装历史记录"
            pkg.confidence = "medium"
        else:
            pkg.group = "unknown"
            pkg.reason = "未找到初始清单与安装历史，无法区分系统自动依赖与用户依赖"
            pkg.confidence = "low"
    elif pkg.priority in ("required", "important"):
        pkg.group = "system"
        pkg.reason = "未找到初始清单；基础优先级且无法读 apt 标记，推断为系统包"
        pkg.confidence = "medium"
    elif has_install_hist:
        pkg.group = "user"
        pkg.reason = "未找到初始清单；存在安装历史，但无法读手动/自动标记"
        pkg.confidence = "low"
    else:
        pkg.group = "unknown"
        pkg.reason = "未找到初始清单与安装历史，无法判断归属"
        pkg.confidence = "low"


def load_snapshot() -> tuple[list[PackageRecord], SystemContext]:
    packages = load_installed_packages()
    ctx = load_system_context(packages)
    for pkg in packages:
        pkg.manual = ctx.is_manual(pkg) if ctx.manual_known else False
        pkg.history = ctx.install_history.get(pkg.name)
        classify_package(pkg, ctx)
    return packages, ctx


# ---------------------------------------------------------------------------
# 用户 DEB 库
# ---------------------------------------------------------------------------


def parse_control_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    last_key: Optional[str] = None
    for raw in text.splitlines():
        if not raw.strip():
            if fields and last_key:
                break
            continue
        if raw[0] in " \t":
            if last_key is None:
                continue
            piece = raw[1:] if raw.startswith(" ") else raw.lstrip("\t")
            if last_key == "Description":
                fields[last_key] = (fields.get(last_key, "") + "\n" + piece).strip("\n")
            else:
                fields[last_key] = (fields.get(last_key, "") + " " + piece.strip()).strip()
        elif ":" in raw:
            key, value = raw.split(":", 1)
            last_key = key.strip()
            fields[last_key] = value.strip()
    return fields


def deb_info(path: str | Path) -> dict[str, str]:
    out = _run(
        [require_tool("dpkg-deb"), "--field", str(Path(path).absolute())],
        timeout=30,
    )
    return parse_control_fields(out)


def deb_contents(path: str | Path) -> str:
    return _run(
        [require_tool("dpkg-deb"), "--contents", str(Path(path).absolute())],
        timeout=90,
    )


def ensure_library_dir(lib_dir: Path) -> None:
    try:
        lib_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DebManagerError(f"无法创建 DEB 库目录 {lib_dir}：{exc}") from exc
    if not lib_dir.is_dir():
        raise DebManagerError(f"DEB 库路径不是目录：{lib_dir}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def import_deb_to_library(
    src: str | Path,
    lib_dir: Path,
    on_conflict=None,
) -> tuple[Optional[Path], str]:
    """把 .deb 复制进独立库。返回 (目标路径或 None, copied/duplicate/in-library/skipped)。"""
    src_path = Path(src).expanduser().absolute()
    lib = Path(lib_dir).expanduser().absolute()
    if src_path.suffix.lower() != ".deb":
        raise DebManagerError(f"不是 .deb 文件：{src_path.name}")
    if not src_path.is_file():
        raise DebManagerError(f"文件不存在：{src_path}")
    ensure_library_dir(lib)
    dest = lib / src_path.name
    try:
        if dest.exists() and os.path.samefile(src_path, dest):
            return dest, "in-library"
    except OSError:
        pass
    if dest.exists():
        if _sha256_file(src_path) == _sha256_file(dest):
            return dest, "duplicate"
        if on_conflict is None or not on_conflict(dest):
            return None, "skipped"
    fd, tmp_name = tempfile.mkstemp(prefix=".import-", suffix=".deb", dir=str(lib))
    try:
        with os.fdopen(fd, "wb") as out_fh:
            with open(src_path, "rb") as in_fh:
                shutil.copyfileobj(in_fh, out_fh)
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest, "copied"


def remove_library_file(path: str | Path, lib_dir: Path) -> None:
    target = Path(path).expanduser().absolute()
    root = Path(lib_dir).expanduser().absolute()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise DebManagerError("拒绝删除 DEB 库目录之外的文件") from exc
    if target.suffix.lower() != ".deb" or not target.is_file():
        raise DebManagerError("不是有效的 DEB 库文件")
    gio = find_tool("gio")
    if not gio:
        raise DebManagerError("未找到 gio，无法把文件移入回收站")
    try:
        proc = subprocess.run(
            [gio, "trash", "--", str(target)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DebManagerError(f"移入回收站失败：{exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"退出码 {proc.returncode}"
        raise DebManagerError(f"移入回收站失败：{detail}")


def scan_library(lib_dir: Path) -> list[DebFile]:
    result: list[DebFile] = []
    try:
        entries = sorted(
            (p for p in lib_dir.iterdir() if p.suffix.lower() == ".deb"),
            key=lambda p: p.name.casefold(),
        )
    except FileNotFoundError:
        return result
    except OSError as exc:
        raise DebManagerError(f"无法读取 DEB 库目录：{exc}") from exc
    for path in entries:
        try:
            if not path.is_file():
                continue
            size = path.stat().st_size
        except OSError as exc:
            result.append(
                DebFile(
                    path=str(path),
                    filename=path.name,
                    size=0,
                    error=f"无法读取文件：{exc}",
                )
            )
            continue
        deb = DebFile(path=str(path), filename=path.name, size=size)
        try:
            fields = deb_info(path)
            deb.fields = fields
            deb.package = fields.get("Package", "").strip()
            deb.version = fields.get("Version", "").strip()
            deb.arch = fields.get("Architecture", "").strip()
            description = fields.get("Description", "")
            deb.summary = description.splitlines()[0] if description else ""
            if not deb.package or not deb.version:
                deb.error = "control 文件缺少 Package 或 Version"
        except DebManagerError as exc:
            deb.error = str(exc)
        result.append(deb)
    return result


def compare_versions(a: str, b: str) -> Optional[int]:
    if not a or not b:
        return None
    if a == b:
        return 0
    if not (VERSION_RE.fullmatch(a) and VERSION_RE.fullmatch(b)):
        return None
    dpkg = require_tool("dpkg")
    try:
        lt = subprocess.run(
            [dpkg, "--compare-versions", a, "lt", b],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None
    if lt == 0:
        return -1
    try:
        gt = subprocess.run(
            [dpkg, "--compare-versions", a, "gt", b],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None
    return 1 if gt == 0 else 0


def deb_state(deb: DebFile, packages: list[PackageRecord]) -> tuple[str, str]:
    if not deb.valid:
        return "error", "无法读取"
    matches = [p for p in packages if p.is_installed and p.name == deb.package]
    same_arch = [p for p in matches if p.arch == deb.arch]
    if same_arch:
        installed = same_arch[0]
        cmp_result = compare_versions(installed.version, deb.version)
        if cmp_result is None:
            return "unknown", f"已安装 {installed.version}（版本无法比较）"
        if cmp_result == 0:
            return "same", f"已安装（同版本 {installed.version}）"
        if cmp_result < 0:
            return "upgrade", f"已安装 {installed.version}，可升级至 {deb.version}"
        return "downgrade", f"已安装较新版本 {installed.version}，本地包较旧"
    if matches:
        return "other-arch", f"未安装此架构（已安装 {matches[0].arch}）"
    return "new", "未安装"


def parse_rdepends(text: str) -> list[str]:
    deps: list[str] = []
    started = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Reverse Depends:"):
            started = True
            continue
        if not started or not stripped:
            continue
        name = stripped.lstrip("|").strip()
        name = re.sub(r"\s*\(.*?\)\s*$", "", name).strip()
        if name and name not in deps:
            deps.append(name)
    return deps


def format_rdepends(deps: list[str]) -> str:
    if not deps:
        return "无（没有已安装的包硬依赖它）"
    shown = "、".join(deps[:40])
    if len(deps) > 40:
        shown += f" … 等 {len(deps)} 个"
    return shown


def parse_autoremove_preview(text: str) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        match = re.match(r"^(?:Remv|Purg)\s+(\S+)", line.strip())
        if match:
            name = match.group(1)
            if name not in names:
                names.append(name)
    return names


def parse_apt_simulation(text: str) -> dict[str, object]:
    """解析 apt-get -s 输出：将移除的包和释放/占用空间。"""
    removed: list[tuple[str, str]] = []
    for line in text.splitlines():
        match = re.match(r"^(Remv|Purg)\s+(\S+)", line.strip())
        if match:
            removed.append((match.group(1), match.group(2)))
    freed = ""
    match = re.search(
        r"After this operation,\s*([^\n]*?)\s+(?:additional\s+)?disk space will be (freed|used)",
        text,
    )
    if match:
        freed = f"{match.group(1)} ({'释放' if match.group(2) == 'freed' else '占用'})"
    return {"removed": removed, "freed": freed}


# ---------------------------------------------------------------------------
# 卸载后的用户级残留扫描（只读）
# ---------------------------------------------------------------------------

USER_RESIDUE_ROOTS = (
    ".config",
    ".local/share",
    ".cache",
    ".local/state",
    ".local/bin",
    ".local/share/applications",
    ".config/autostart",
    ".config/systemd/user",
)
ROOT_RESIDUE_SUFFIXES = (".dpkg-old", ".dpkg-new", ".dpkg-dist", ".dpkg-tmp")
_MAX_SIZE_ENTRIES = 20000


@dataclass
class ResidueItem:
    path: str
    kind: str
    confidence: str
    evidence: str
    size_bytes: int
    selected: bool = False
    note: str = ""


def _path_size(path: Path) -> int:
    try:
        st = path.lstat()
    except OSError:
        return 0
    if not stat.S_ISDIR(st.st_mode):
        return st.st_size if stat.S_ISREG(st.st_mode) else 0
    total = 0
    seen = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            seen += 1
            if seen > _MAX_SIZE_ENTRIES:
                return total
            try:
                entry_stat = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(entry_stat.st_mode):
                stack.append(Path(entry.path))
            elif stat.S_ISREG(entry_stat.st_mode):
                total += entry_stat.st_size
    return total


def package_identities(pkg_name: str, dpkg_listing: str = "") -> dict[str, object]:
    """从包名、dpkg -L 文件清单和 desktop 文件提取可匹配的目录/可执行名。"""
    base = pkg_name.split(":", 1)[0]
    names: dict[str, str] = {base: "high"}
    exec_names: set[str] = set()
    desktop_ids: set[str] = set()
    for raw in dpkg_listing.splitlines():
        raw = raw.strip()
        if not raw.startswith("/"):
            continue
        p = Path(raw)
        if raw.endswith(".desktop"):
            desktop_ids.add(p.name[: -len(".desktop")])
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
            for line in text.splitlines():
                if line.startswith("Exec="):
                    try:
                        parts = shlex.split(line[5:].strip())
                    except ValueError:
                        parts = []
                    if parts:
                        exec_names.add(os.path.basename(parts[0]))
            continue
        if p.parent in (
            Path("/usr/bin"),
            Path("/bin"),
            Path("/usr/sbin"),
            Path("/sbin"),
            Path("/usr/games"),
            Path("/usr/local/bin"),
        ):
            exec_names.add(p.name)
    for name in desktop_ids:
        names.setdefault(name, "high")
    for name in exec_names:
        if name and name not in names:
            names[name] = "medium"
    return {
        "names": names,
        "exec_names": exec_names,
        "desktop_ids": desktop_ids,
    }


def _desktop_exec_name(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    for line in text.splitlines():
        if line.startswith("Exec="):
            try:
                parts = shlex.split(line[5:].strip())
            except ValueError:
                parts = []
            if parts:
                return os.path.basename(parts[0])
    return ""


def validate_user_residue_path(path: str | Path, home: Optional[Path] = None) -> tuple[bool, Path, str]:
    """目标必须落在白名单用户目录内，且不能是白名单根目录本身。"""
    home_path = (home or Path.home()).expanduser().resolve(strict=False)
    raw = Path(path).expanduser()
    if not raw.is_absolute():
        raw = home_path / raw
    raw = Path(os.path.normpath(str(raw)))
    try:
        target = raw.resolve(strict=False)
    except OSError as exc:
        return False, raw, f"无法解析路径：{exc}"
    roots = [(home_path / rel).resolve(strict=False) for rel in USER_RESIDUE_ROOTS]
    for root in roots:
        if target == root:
            return False, target, "拒绝删除白名单根目录本身"
        if root in target.parents:
            return True, raw, ""
    return False, target, "路径不在允许清理的用户目录内（或经符号链接指向了外部）"


def scan_user_residue(
    pkg_name: str,
    identities: Optional[dict[str, object]] = None,
    home: Optional[Path] = None,
) -> list[ResidueItem]:
    """只读扫描包名相关的用户级残留，返回带依据和置信度的候选列表。"""
    home_path = (home or Path.home()).expanduser()
    ident = identities or package_identities(pkg_name)
    names: dict[str, str] = dict(ident.get("names", {}))  # type: ignore[arg-type]
    exec_names: set[str] = set(ident.get("exec_names", set()))  # type: ignore[arg-type]
    desktop_ids: set[str] = set(ident.get("desktop_ids", set()))  # type: ignore[arg-type]
    base = pkg_name.split(":", 1)[0]
    found: dict[str, ResidueItem] = {}

    def add(path: Path, kind: str, confidence: str, evidence: str) -> None:
        key = str(path)
        if key in found:
            return
        ok, target, reason = validate_user_residue_path(path, home_path)
        if not ok:
            return
        is_dir = path.is_dir() and not path.is_symlink()
        found[key] = ResidueItem(
            path=key,
            kind=kind,
            confidence=confidence,
            evidence=evidence,
            size_bytes=_path_size(path),
            selected=confidence == "high",
            note="" if path.exists() else reason,
        )

    for rel in (".config", ".local/share", ".cache", ".local/state"):
        root = home_path / rel
        if not root.is_dir():
            continue
        try:
            children = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for child in children:
            if child.name in names:
                confidence = names[child.name]
                add(
                    child,
                    "目录" if child.is_dir() else "文件",
                    confidence,
                    f"名称与 {'软件包名' if child.name == base else '软件包/desktop/可执行名'} 匹配",
                )

    bin_dir = home_path / ".local" / "bin"
    if bin_dir.is_dir():
        for name in exec_names:
            candidate = bin_dir / name
            if candidate.exists() or candidate.is_symlink():
                add(candidate, "可执行文件", "medium", f"与包内可执行名 {name} 匹配")

    for rel, label in (
        (".local/share/applications", "desktop 入口"),
        (".config/autostart", "自启动项"),
    ):
        directory = home_path / rel
        if not directory.is_dir():
            continue
        try:
            entries = sorted(directory.glob("*.desktop"))
        except OSError:
            continue
        for entry in entries:
            stem = entry.name[: -len(".desktop")]
            exec_name = _desktop_exec_name(entry)
            if stem in desktop_ids or exec_name in exec_names:
                add(
                    entry,
                    label,
                    "high" if stem in desktop_ids else "medium",
                    f"desktop 文件名或 Exec（{exec_name or stem}）与软件包匹配",
                )

    unit_dir = home_path / ".config" / "systemd" / "user"
    if unit_dir.is_dir():
        try:
            units = list(unit_dir.glob("*.service")) + list(unit_dir.glob("*.timer"))
        except OSError:
            units = []
        for unit in units:
            if unit.name.startswith(base + ".") or unit.name.startswith(base + "-"):
                add(unit, "systemd 用户单元", "medium", f"单元名以 {base} 开头")

    if base == APP_NAME.lower():
        own_data = home_path / ".local" / "share" / APP_NAME.lower()
        if str(own_data) in found:
            item = found[str(own_data)]
            item.confidence = "low"
            item.selected = False
            item.evidence = "Debscope 自身数据目录（含 DEB 库与备份），默认保留"

    items = sorted(found.values(), key=lambda item: item.path)
    return items


def scan_root_residue(pkg_name: str, etc_dir: Path = Path("/etc")) -> list[ResidueItem]:
    """只读列出 /etc 下属于该包的 dpkg 旧文件/新文件/分发文件。"""
    base = pkg_name.split(":", 1)[0]
    items: list[ResidueItem] = []
    if not etc_dir.is_dir():
        return items
    for dirpath, _dirnames, filenames in os.walk(etc_dir):
        for filename in filenames:
            if not filename.startswith(base):
                continue
            suffix = next(
                (s for s in ROOT_RESIDUE_SUFFIXES if filename.endswith(s)), None
            )
            if suffix is None:
                continue
            path = Path(dirpath) / filename
            items.append(
                ResidueItem(
                    path=str(path),
                    kind="系统文件",
                    confidence="high",
                    evidence=f"文件名以包名开头，后缀 {suffix}",
                    size_bytes=_path_size(path),
                    selected=False,
                )
            )
    return items


def find_processes_using(paths: list[str]) -> list[str]:
    """检查 /proc/*/exe 和 cwd 是否位于这些路径下；只警告，不杀进程。"""
    targets = []
    for raw in paths:
        try:
            targets.append(Path(raw).resolve(strict=False))
        except OSError:
            continue
    if not targets:
        return []
    hits: list[str] = []
    try:
        pids = [name for name in os.listdir("/proc") if name.isdigit()]
    except OSError:
        return hits
    for pid in pids:
        for link in ("exe", "cwd"):
            try:
                resolved = Path(os.readlink(f"/proc/{pid}/{link}")).resolve(strict=False)
            except OSError:
                continue
            if any(resolved == t or t in resolved.parents for t in targets):
                try:
                    comm = Path(f"/proc/{pid}/comm").read_text(
                        encoding="utf-8", errors="ignore"
                    ).strip()
                except OSError:
                    comm = ""
                hits.append(f"PID {pid} {comm}：{link} 在 {resolved}")
                break
    return hits


def trash_user_residue(paths: list[str], home: Optional[Path] = None) -> tuple[list[str], list[tuple[str, str]]]:
    """白名单校验后逐个用 gio trash 移入回收站，返回成功/失败分组。"""
    gio = find_tool("gio")
    if not gio:
        return [], [(p, "未找到 gio，无法移入回收站") for p in paths]
    trashed: list[str] = []
    failed: list[tuple[str, str]] = []
    for raw in paths:
        ok, target, reason = validate_user_residue_path(raw, home)
        if not ok:
            failed.append((raw, reason))
            continue
        try:
            proc = subprocess.run(
                [gio, "trash", "--", str(target)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            failed.append((raw, f"执行 gio trash 失败：{exc}"))
            continue
        if proc.returncode == 0:
            trashed.append(raw)
        else:
            detail = (proc.stderr or proc.stdout or "").strip()
            failed.append((raw, detail or f"gio trash 退出码 {proc.returncode}"))
    return trashed, failed


# ---------------------------------------------------------------------------
# 提权后端（仅标准库；由 pkexec 以 root 调用）
# ---------------------------------------------------------------------------


def validate_package_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or len(name) > 255
        or not PACKAGE_NAME_RE.fullmatch(name)
    ):
        raise PrivilegedRequestError(f"非法的软件包名：{name!r}")
    return name


def _package_status(key: str) -> str:
    dpkg_query = find_tool("dpkg-query")
    if not dpkg_query:
        return ""
    try:
        proc = subprocess.run(
            [dpkg_query, "-W", "-f=${Status}", key],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _package_is_held(key: str) -> bool:
    return _package_status(key).startswith("hold ")


def _deb_package_keys(path: Path) -> list[str]:
    dpkg_deb = find_tool("dpkg-deb")
    if not dpkg_deb:
        return []
    try:
        proc = subprocess.run(
            [dpkg_deb, "--field", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    fields = parse_control_fields(proc.stdout)
    name = fields.get("Package", "").strip()
    arch = fields.get("Architecture", "").strip()
    if not name:
        return []
    keys = [f"{name}:{arch}" if arch else name]
    if name not in keys:
        keys.append(name)
    return keys


def build_privileged_command(op: str, args: list[str]) -> list[str]:
    apt_get = require_tool("apt-get")
    apt_mark = require_tool("apt-mark")

    if op in ("remove", "purge", "mark-manual", "mark-auto", "hold", "unhold"):
        if len(args) != 1:
            raise PrivilegedRequestError(f"操作 {op} 需要且只需要一个包名")
        pkg = validate_package_name(args[0])
        if op == "remove":
            cmd = [apt_get, "-y"]
            if _package_is_held(pkg):
                cmd.append("--allow-change-held-packages")
            cmd.extend(["remove", pkg])
            return cmd
        if op == "purge":
            cmd = [apt_get, "-y"]
            if _package_is_held(pkg):
                cmd.append("--allow-change-held-packages")
            cmd.extend(["purge", pkg])
            return cmd
        if op == "mark-manual":
            return [apt_mark, "manual", pkg]
        if op == "mark-auto":
            return [apt_mark, "auto", pkg]
        if op == "hold":
            return [apt_mark, "hold", pkg]
        return [apt_mark, "unhold", pkg]

    if op == "purge-many":
        if not args:
            raise PrivilegedRequestError("没有要清理的软件包")
        pkgs = [validate_package_name(arg) for arg in args]
        cmd = [apt_get, "-y"]
        if any(_package_is_held(pkg) for pkg in pkgs):
            cmd.append("--allow-change-held-packages")
        cmd.append("purge")
        cmd.extend(pkgs)
        return cmd

    if op == "clean-root-residue":
        if not args:
            raise PrivilegedRequestError("没有要清理的系统残留文件")
        rm = require_tool("rm")
        paths: list[str] = []
        for raw in args:
            path = Path(raw).expanduser()
            if not path.is_absolute():
                raise PrivilegedRequestError(f"系统残留路径必须是绝对路径：{raw}")
            try:
                resolved = path.resolve(strict=False)
            except OSError as exc:
                raise PrivilegedRequestError(f"无法解析路径：{raw}（{exc}）") from exc
            if resolved == Path("/etc") or Path("/etc") not in resolved.parents:
                raise PrivilegedRequestError(f"只允许清理 /etc 下的系统残留：{raw}")
            if not resolved.name.endswith(ROOT_RESIDUE_SUFFIXES):
                raise PrivilegedRequestError(f"不安全的系统残留文件名：{raw}")
            paths.append(str(resolved))
        return [rm, "-f", "--", *paths]

    if op == "autoremove":
        if args:
            raise PrivilegedRequestError("autoremove 不接受额外参数")
        return [apt_get, "-y", "autoremove", "--purge"]

    if op == "install-local":
        if len(args) not in (1, 2):
            raise PrivilegedRequestError("install-local 需要文件路径和可选模式")
        path = Path(args[0]).expanduser().absolute()
        if path.suffix.lower() != ".deb":
            raise PrivilegedRequestError("只能安装 .deb 文件")
        if not path.is_file():
            raise PrivilegedRequestError(f"DEB 文件不存在：{path}")
        mode = args[1] if len(args) == 2 else "install"
        if mode not in ("install", "reinstall", "downgrade"):
            raise PrivilegedRequestError(f"不支持的安装模式：{mode}")
        cmd = [apt_get, "-y"]
        if any(_package_is_held(key) for key in _deb_package_keys(path)):
            cmd.append("--allow-change-held-packages")
        if mode == "reinstall":
            cmd.append("--reinstall")
        elif mode == "downgrade":
            cmd.append("--allow-downgrades")
        cmd.extend(["install", str(path)])
        return cmd

    raise PrivilegedRequestError(f"未知操作：{op}")


def run_privileged(args: list[str]) -> int:
    if not args:
        print("错误：缺少操作名", file=sys.stderr, flush=True)
        return 2
    try:
        command = build_privileged_command(args[0], args[1:])
    except (PrivilegedRequestError, DebManagerError) as exc:
        print(f"错误：{exc}", file=sys.stderr, flush=True)
        return 2
    if os.geteuid() != 0:
        print(
            "错误：更改系统软件包需要 root 权限，请通过 pkexec 或 sudo 调用。",
            file=sys.stderr,
            flush=True,
        )
        return 2
    print("$ " + shlex.join(command), flush=True)
    try:
        proc = subprocess.run(command, env=privileged_env())
    except OSError as exc:
        print(f"无法执行：{exc}", file=sys.stderr, flush=True)
        return 127
    print(f"\n[退出码 {proc.returncode}]", flush=True)
    return proc.returncode if proc.returncode >= 0 else 1


def privileged_argv(op: str, args: list[str]) -> list[str]:
    script = os.path.abspath(__file__)
    python = "/usr/bin/python3" if os.path.isfile("/usr/bin/python3") else sys.executable
    base = [python, script, PRIV_FLAG, op, *[str(a) for a in args]]
    if os.geteuid() == 0:
        return base
    pkexec = find_tool("pkexec")
    if not pkexec:
        raise DebManagerError(
            "未找到 pkexec，无法发起管理员授权。请先安装 PolicyKit（pkexec），"
            "或以 root 身份运行本程序。"
        )
    return [pkexec, *base]


# ---------------------------------------------------------------------------
# GTK 图形界面（仅普通启动时导入 GTK）
# ---------------------------------------------------------------------------


def _is_privileged_invocation(argv: list[str]) -> bool:
    return len(argv) > 1 and argv[1] == PRIV_FLAG


if _is_privileged_invocation(sys.argv):
    def main(argv=None) -> int:
        args = list(sys.argv[1:] if argv is None else argv)
        if args and args[0] == PRIV_FLAG:
            args = args[1:]
        return run_privileged(args)
else:
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gio, GLib, Gtk, Pango

    PKG_COL_KEY = 0
    PKG_COL_NAME = 1
    PKG_COL_VERSION = 2
    PKG_COL_GROUP_LABEL = 3
    PKG_COL_GROUP_KEY = 4
    PKG_COL_SIZE_TEXT = 5
    PKG_COL_SIZE_KB = 6
    PKG_COL_SECTION = 7
    PKG_COL_SUMMARY = 8
    PKG_COL_TOOLTIP = 9

    LIB_COL_PATH = 0
    LIB_COL_NAME = 1
    LIB_COL_VERSION = 2
    LIB_COL_ARCH = 3
    LIB_COL_SIZE_TEXT = 4
    LIB_COL_SIZE_KB = 5
    LIB_COL_STATUS_LABEL = 6
    LIB_COL_STATUS_KEY = 7
    LIB_COL_TOOLTIP = 8

    BADGE_CLASSES = (
        "badge-system",
        "badge-user",
        "badge-auto",
        "badge-residual",
        "badge-unknown",
        "badge-new",
        "badge-same",
        "badge-upgrade",
        "badge-downgrade",
        "badge-other-arch",
        "badge-error",
    )
    LIB_ACTION_LABELS = {
        "new": "安装…",
        "other-arch": "安装…",
        "same": "重新安装…",
        "upgrade": "升级…",
        "downgrade": "降级安装…",
    }
    LIB_BACKEND_MODES = {
        "new": "install",
        "other-arch": "install",
        "same": "reinstall",
        "upgrade": "install",
        "downgrade": "downgrade",
    }

    def _is_dark_theme() -> bool:
        settings = Gtk.Settings.get_default()
        if settings is None:
            return False
        try:
            name = (settings.props.gtk_theme_name or "").lower()
            prefer_dark = bool(settings.props.gtk_application_prefer_dark_theme)
        except Exception:
            return False
        return prefer_dark or "dark" in name or "black" in name

    def _brand_icon_path() -> Optional[str]:
        here = Path(__file__).resolve().parent
        for candidate in (
            here / "assets" / "icon.png",
            here / "assets" / "icons" / "hicolor" / "256x256" / "apps" / "debscope.png",
            Path("/usr/share/icons/hicolor/512x512/apps/debscope.png"),
            Path("/usr/share/icons/hicolor/256x256/apps/debscope.png"),
        ):
            if candidate.is_file():
                return str(candidate)
        return None

    def _brand_pixbuf(size: int):
        icon_path = _brand_icon_path()
        if not icon_path:
            return None
        try:
            from gi.repository import GdkPixbuf

            return GdkPixbuf.Pixbuf.new_from_file_at_scale(
                icon_path, size, size, True
            )
        except Exception:
            return None

    def _brand_image(size: int = 96):
        pixbuf = _brand_pixbuf(size)
        if pixbuf is not None:
            image = Gtk.Image.new_from_pixbuf(pixbuf)
        else:
            image = Gtk.Image.new_from_icon_name(
                "system-software-install", Gtk.IconSize.DIALOG
            )
        image.set_halign(Gtk.Align.CENTER)
        return image

    def _register_brand_icon() -> bool:
        """把图标注册到 GTK 图标主题，按图标名设置才能生成 _NET_WM_ICON。"""
        theme = Gtk.IconTheme.get_default()
        if theme is not None and theme.has_icon("debscope"):
            return True
        if _brand_icon_path() is None:
            return False
        try:
            for size in (16, 24, 32, 48, 64, 128, 256):
                pixbuf = _brand_pixbuf(size)
                if pixbuf is not None:
                    Gtk.IconTheme.add_builtin_icon("debscope", size, pixbuf)
        except Exception:
            return False
        return True

    def _set_brand_window_icon(window) -> None:
        try:
            if _register_brand_icon():
                window.set_icon_name("debscope")
            else:
                window.set_icon_name("system-software-install")
        except Exception:
            pass

    def make_palette(dark: bool) -> dict[str, str]:
        if dark:
            return {
                "user_color": "#8ff0a4",
                "auto_color": "#f8e45c",
                "system_color": "#99c1f1",
                "residual_color": "#ff7b72",
                "unknown_color": "#c0bfbc",
                "empty_color": "#e0dedd",
                "sidebar_bg": "alpha(@theme_fg_color, 0.04)",
                "pill_bg": "alpha(@theme_fg_color, 0.10)",
                "card_bg": "alpha(@theme_selected_bg_color, 0.18)",
                "selected_bg": "@theme_selected_bg_color",
                "user_bg": "rgba(46,194,126,0.18)",
                "auto_bg": "rgba(229,165,10,0.20)",
                "system_bg": "rgba(53,132,228,0.22)",
                "residual_bg": "rgba(224,27,36,0.20)",
                "unknown_bg": "rgba(119,118,123,0.25)",
            }
        return {
            "user_color": "#1a7f4e",
            "auto_color": "#8a5a00",
            "system_color": "#1c62b9",
            "residual_color": "#a51d2d",
            "unknown_color": "#55565a",
            "empty_color": "#4a4a4a",
            "sidebar_bg": "alpha(@theme_fg_color, 0.03)",
            "pill_bg": "alpha(@theme_fg_color, 0.07)",
            "card_bg": "alpha(@theme_selected_bg_color, 0.08)",
            "selected_bg": "@theme_selected_bg_color",
            "user_bg": "rgba(46,194,126,0.16)",
            "auto_bg": "rgba(229,165,10,0.18)",
            "system_bg": "rgba(53,132,228,0.14)",
            "residual_bg": "rgba(224,27,36,0.13)",
            "unknown_bg": "rgba(119,118,123,0.16)",
        }

    CSS_TEMPLATE = """
.sidebar-panel { background-color: $sidebar_bg; }
.sidebar-heading { font-size: 11px; font-weight: bold; color: @insensitive_fg_color; }
.sidebar-row { padding: 7px 10px; border-radius: 8px; }
.sidebar-row:selected { background-color: $selected_bg; }
.sidebar-row:selected label { color: @theme_selected_fg_color; }
.sidebar-row:selected .count-pill {
    color: @theme_selected_fg_color;
    background-color: alpha(@theme_selected_fg_color, 0.18);
}
.count-pill {
    background-color: $pill_bg;
    color: @insensitive_fg_color;
    border-radius: 999px;
    padding: 1px 8px;
    font-size: 11px;
}
.info-card { background-color: $card_bg; border-radius: 10px; padding: 12px; }
.card-title { font-weight: bold; font-size: 13px; }
.muted { color: @insensitive_fg_color; font-size: 12px; }
.detail-title { font-size: 20px; font-weight: bold; }
.detail-sub { color: @insensitive_fg_color; font-size: 12px; }
.detail-caption { color: @insensitive_fg_color; font-size: 12px; }
.detail-value { font-size: 13px; }
.empty-title { font-size: 16px; font-weight: bold; color: $empty_color; }
.empty-sub { color: @insensitive_fg_color; font-size: 12px; }
.badge {
    border-radius: 999px;
    padding: 2px 9px;
    font-size: 11px;
    font-weight: bold;
}
.badge-system { background-color: $system_bg; color: $system_color; }
.badge-user { background-color: $user_bg; color: $user_color; }
.badge-auto { background-color: $auto_bg; color: $auto_color; }
.badge-residual { background-color: $residual_bg; color: $residual_color; }
.badge-unknown { background-color: $unknown_bg; color: $unknown_color; }
.badge-new { background-color: $unknown_bg; color: $unknown_color; }
.badge-same { background-color: $user_bg; color: $user_color; }
.badge-upgrade { background-color: $system_bg; color: $system_color; }
.badge-downgrade { background-color: $auto_bg; color: $auto_color; }
.badge-other-arch { background-color: $auto_bg; color: $auto_color; }
.badge-error { background-color: $residual_bg; color: $residual_color; }
.success-text { color: $user_color; font-weight: bold; }
.error-text { color: $residual_color; font-weight: bold; }
"""

    LEGEND_TEXT = """Debscope 如何区分软件包

先厘清一个概念：APT 与 DEB 不是两种并列的软件包。
· .deb 是软件包格式，dpkg 负责安装它并维护“已安装包数据库”。
· APT（apt / apt-get / 软件中心等）是下载 .deb、解析依赖、再调用 dpkg 的前端。
所以“已安装软件包”列表里全部都是 dpkg 管理的 .deb 包：无论通过
apt install、软件中心、GDebi 还是 dpkg -i 安装，APT 都不会产生另一种包。
· “用户 DEB 库”是另一回事：它是你下载到本地的 .deb 文件收纳目录，
  导入不等于安装；安装成功后，包才会出现在“已安装软件包”列表里。

「系统原生」与「用户安装」并不是 dpkg 自带的字段，本程序按以下依据判断：

1. 安装器初始清单
   /var/log/installer/initial-status.gz（或 initial-status）记录了安装系统时的包。
   在清单内（按包名 + 架构匹配）→「系统原生」，置信度高。

2. 初始清单之外
   再看 apt-mark 的手动/自动标记：
   · 手动安装（manual）→「用户安装」：通常是你用 apt、软件中心等方式主动装的。
   · 自动安装（auto）→「用户依赖」：通常是被其他包拉进来的依赖。
   apt-mark 不可用时，改用 /var/lib/apt/extended_states。

3. 配置残留
   dpkg 状态为 config-files（界面中的 rc）→「配置残留」：
   软件本体已经卸载，只剩配置文件，可“清除配置残留”。

4. 未确定
   缺少安装器初始清单、又没有足够安装历史时，不会强行归类为系统或用户，
   而是显示「未确定」，并标明置信度（高/中/低）。

5. 其他数据
   · dpkg-query 提供版本、架构、优先级、描述、依赖等已安装信息。
   · /var/log/apt/history.log* 提供最近的安装/升级记录（详情里的“最近变动”）。
   · 版本锁定状态取自 dpkg 的 hold 标记。

需要注意的局限
· 分类表达的是“来源判断”，不是安全评级。
· 安装系统之后由系统工具、语言包、驱动管理器等自动追加的包，
  也可能不在初始清单里，从而被归入“用户安装/用户依赖”。
· 初始清单缺失时（部分 Debian 系统），只能结合基础优先级和安装历史推断。
· apt-mark 的手动/自动是当前状态，可以随时被修改；修改后分类会随之变化。
· 用户 DEB 库是独立目录，库中的 .deb 不会自动安装，也不会自动加入系统。

系统操作方式
· 卸载/彻底卸载/锁定/修改手动或自动标记/清理孤立依赖，都会通过 pkexec
  请求管理员授权，再调用系统自带的 apt-get / apt-mark。
· 安装本地 DEB 使用 apt-get install /绝对路径/file.deb，依赖由 APT 解析。
· 所有读取和分类都在本机完成；本程序自身不联网。
"""

    class OperationDialog(Gtk.Dialog):
        """显示提权命令及其输出。执行期间不允许关闭。"""

        def __init__(self, parent, title: str, command_text: str):
            super().__init__(title=title, transient_for=parent, modal=True)
            _set_brand_window_icon(self)
            self.set_default_size(760, 460)
            self._running = True
            area = self.get_content_area()
            wrapper = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            wrapper.set_margin_start(14)
            wrapper.set_margin_end(14)
            wrapper.set_margin_top(12)
            wrapper.set_margin_bottom(6)
            self.headline = Gtk.Label(xalign=0)
            self.headline.set_line_wrap(True)
            self.headline.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
            wrapper.pack_start(self.headline, False, False, 0)
            self.command_label = Gtk.Label(label=command_text, xalign=0)
            self.command_label.set_selectable(True)
            self.command_label.set_line_wrap(True)
            self.command_label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
            self.command_label.get_style_context().add_class("muted")
            wrapper.pack_start(self.command_label, False, False, 0)
            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_shadow_type(Gtk.ShadowType.IN)
            scrolled.set_vexpand(True)
            self.textview = Gtk.TextView()
            self.textview.set_editable(False)
            self.textview.set_cursor_visible(False)
            self.textview.set_monospace(True)
            self.textview.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.textview.set_left_margin(8)
            self.textview.set_right_margin(8)
            self.textview.set_top_margin(8)
            self.textview.set_bottom_margin(8)
            scrolled.add(self.textview)
            wrapper.pack_start(scrolled, True, True, 0)
            bottom = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.spinner = Gtk.Spinner()
            self.spinner.start()
            self.status_label = Gtk.Label(label="正在执行…", xalign=0)
            bottom.pack_start(self.spinner, False, False, 0)
            bottom.pack_start(self.status_label, True, True, 0)
            wrapper.pack_start(bottom, False, False, 0)
            area.pack_start(wrapper, True, True, 0)
            self.add_button("关闭", Gtk.ResponseType.CLOSE)
            self._close_button = self.get_widget_for_response(Gtk.ResponseType.CLOSE)
            self._close_button.set_sensitive(False)
            self.connect("response", self._on_response)
            self.connect("delete-event", self._on_delete)

        def append(self, text: str) -> bool:
            buffer = self.textview.get_buffer()
            buffer.insert(buffer.get_end_iter(), text)
            self.textview.scroll_to_iter(buffer.get_end_iter(), 0.0, False, 0.0, 0.0)
            return False

        def finish(self, rc: int) -> None:
            self._running = False
            self.spinner.stop()
            self.spinner.hide()
            self._close_button.set_sensitive(True)
            style = self.status_label.get_style_context()
            style.remove_class("success-text")
            style.remove_class("error-text")
            if rc == 0:
                self.status_label.set_text("完成（退出码 0）")
                style.add_class("success-text")
            else:
                hints = {
                    126: "授权被取消或 pkexec 未获授权",
                    127: "找不到命令或授权失败",
                }
                hint = hints.get(rc, "")
                text = f"失败（退出码 {rc}）"
                if hint:
                    text += "：" + hint
                self.status_label.set_text(text)
                style.add_class("error-text")

        def _on_response(self, dialog, response_id):
            if self._running:
                return
            self.destroy()

        def _on_delete(self, widget, event):
            return self._running

    class DebManagerWindow(Gtk.Window):
        def __init__(self, startup_paths=None):
            super().__init__(title=APP_NAME)
            self.set_default_size(1220, 800)
            self.set_size_request(940, 620)
            try:
                self.set_wmclass("debscope", "debscope")
            except Exception:
                pass
            _set_brand_window_icon(self)
            self._dark = _is_dark_theme()
            self._palette = make_palette(self._dark)
            self._install_css()

            self._closing = False
            self._packages: list[PackageRecord] = []
            self._pkg_by_key: dict[str, PackageRecord] = {}
            self._ctx: Optional[SystemContext] = None
            self._packages_ready = False
            self._pkg_error: Optional[str] = None
            self._pkg_loading = False
            self._lib_loading = False
            self._filter_key = "all"
            self._search_text = ""
            self._lib_search_text = ""
            self._selected_key: Optional[str] = None
            self._selected_lib_path: Optional[str] = None
            self._filter_rows: dict[str, Gtk.ListBoxRow] = {}
            self._filter_count_labels: dict[str, Gtk.Label] = {}
            self._rdep_cache: dict[str, str] = {}
            self._rdep_pending: set[str] = set()
            self._desc_cache: dict[str, str] = {}
            self._desc_pending: set[str] = set()
            self._desc_timer_id: Optional[int] = None
            self._rdep_timer_id: Optional[int] = None
            self._desc_wanted: Optional[str] = None
            self._rdep_wanted: Optional[tuple[str, str]] = None
            self._pkg_field_labels: dict[str, Gtk.Label] = {}
            self._lib_field_labels: dict[str, Gtk.Label] = {}
            self._library_dir = library_dir()
            self._library_files: list[DebFile] = []
            self._library_by_path: dict[str, DebFile] = {}
            self._lib_state: dict[str, tuple[str, str]] = {}
            self._lib_error: Optional[str] = None
            self._lib_refresh_pending = False
            self._pending_lib_select: Optional[str] = None
            self._operation_running = False
            self._bg_tasks = 0
            self._startup_paths = [str(p) for p in (startup_paths or [])]

            self.stack = Gtk.Stack()
            self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            self.stack.set_transition_duration(160)

            header, self.refresh_button = self._build_header()
            self.set_titlebar(header)

            self.stack.add_titled(
                self._build_packages_page(), "packages", "已安装软件包（dpkg）"
            )
            self.stack.add_titled(
                self._build_library_page(), "library", "用户 DEB 库"
            )
            self.stack.set_visible_child_name("packages")

            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            outer.pack_start(self.stack, True, True, 0)
            outer.pack_start(
                Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL),
                False,
                False,
                0,
            )
            status_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            status_bar.set_margin_start(12)
            status_bar.set_margin_end(12)
            status_bar.set_margin_top(6)
            status_bar.set_margin_bottom(6)
            self.status_label = Gtk.Label(
                xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END
            )
            self.status_label.get_style_context().add_class("muted")
            status_bar.pack_start(self.status_label, True, True, 0)
            version_label = Gtk.Label(label=f"v{APP_VERSION}", xalign=1)
            version_label.get_style_context().add_class("muted")
            status_bar.pack_end(version_label, False, False, 0)
            outer.pack_start(status_bar, False, False, 0)
            self.add(outer)

            self.connect("destroy", self._on_destroy)
            self._add_accelerators()
            self._update_busy_ui()
            self._refresh_all()
            self._refresh_library()

        # ---------- 基础界面 ----------

        def _install_css(self) -> None:
            css = Template(CSS_TEMPLATE).substitute(self._palette)
            provider = Gtk.CssProvider()
            provider.load_from_data(css.encode("utf-8"))
            screen = Gdk.Screen.get_default()
            if screen is not None:
                Gtk.StyleContext.add_provider_for_screen(
                    screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
                )

        def _on_destroy(self, *args):
            self._closing = True

        def _add_accelerators(self) -> None:
            accel = Gtk.AccelGroup()
            self.add_accel_group(accel)

            def bind(accel_str, callback):
                key, mods = Gtk.accelerator_parse(accel_str)
                if key and mods:
                    accel.connect(key, mods, 0, callback)

            def on_refresh(*_args):
                self._on_refresh_clicked()
                return True

            def on_find(*_args):
                if self.stack.get_visible_child_name() == "library":
                    self.lib_search.grab_focus()
                else:
                    self.pkg_search.grab_focus()
                return True

            def on_quit(*_args):
                self.close()
                return True

            bind("<Control>r", on_refresh)
            bind("<Control>f", on_find)
            bind("<Control>q", on_quit)

        def _build_header(self):
            header = Gtk.HeaderBar()
            header.set_show_close_button(True)
            header.set_title(APP_NAME)
            switcher = Gtk.StackSwitcher()
            switcher.set_stack(self.stack)
            switcher.set_halign(Gtk.Align.CENTER)
            header.set_custom_title(switcher)
            self.spinner = Gtk.Spinner()
            self.spinner.set_no_show_all(True)
            header.pack_end(self._build_menu_button())
            refresh = Gtk.Button.new_from_icon_name(
                "view-refresh-symbolic", Gtk.IconSize.BUTTON
            )
            refresh.set_tooltip_text("重新扫描软件包与 DEB 库 (Ctrl+R)")
            refresh.connect("clicked", self._on_refresh_clicked)
            header.pack_end(refresh)
            header.pack_end(self.spinner)
            return header, refresh

        def _menu_item(self, box, label: str, callback, popover) -> None:
            item = Gtk.ModelButton()
            item.set_property("text", label)

            def on_clicked(*_args):
                popover.popdown()
                GLib.idle_add(self._menu_callback, callback)

            item.connect("clicked", on_clicked)
            box.pack_start(item, False, False, 0)

        def _menu_callback(self, callback) -> bool:
            try:
                callback()
            except Exception:
                logging.exception("菜单操作失败")
                self._show_error("操作失败", "菜单操作发生异常，详情见终端日志。")
            return False

        def _build_menu_button(self):
            menu_btn = Gtk.MenuButton()
            menu_btn.set_image(
                Gtk.Image.new_from_icon_name(
                    "open-menu-symbolic", Gtk.IconSize.BUTTON
                )
            )
            menu_btn.set_tooltip_text("菜单")
            popover = Gtk.Popover()
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            box.set_margin_top(6)
            box.set_margin_bottom(6)
            box.set_margin_start(6)
            box.set_margin_end(6)
            self._menu_item(box, "关于", self._show_about, popover)
            box.show_all()
            popover.add(box)
            menu_btn.set_popover(popover)
            return menu_btn

        def _update_busy_ui(self) -> None:
            busy = self._pkg_loading or self._lib_loading or self._bg_tasks > 0
            if busy:
                self.spinner.show()
                self.spinner.start()
            else:
                self.spinner.stop()
                self.spinner.hide()
            if hasattr(self, "refresh_button"):
                self.refresh_button.set_sensitive(
                    not (
                        self._pkg_loading
                        or self._operation_running
                        or self._bg_tasks > 0
                    )
                )

        def _run_background(
            self,
            work,
            done=None,
            failed=None,
            label: str = "后台任务",
        ) -> None:
            """把外部命令/磁盘扫描放到线程，结果回主线程处理，避免卡住界面。"""
            self._bg_tasks += 1
            self._update_busy_ui()

            def worker() -> None:
                result = None
                error: Optional[BaseException] = None
                try:
                    result = work()
                except Exception as exc:
                    logging.exception("%s失败", label)
                    error = exc
                GLib.idle_add(
                    self._deliver_background, result, error, done, failed, label
                )

            threading.Thread(target=worker, daemon=True).start()

        def _deliver_background(self, result, error, done, failed, label) -> bool:
            self._bg_tasks = max(0, self._bg_tasks - 1)
            self._update_busy_ui()
            if self._closing:
                return False
            try:
                if error is not None:
                    if failed is not None:
                        failed(error)
                    else:
                        self._show_error(
                            "后台任务失败", f"{label}：{error}"
                        )
                elif done is not None:
                    done(result)
            except Exception as exc:
                logging.exception("%s回主线程后处理失败", label)
                self._show_error("操作失败", f"{label}：{exc}")
            return False

        def _append_text_column(
            self,
            treeview,
            title: str,
            col: int,
            width: Optional[int] = None,
            sort_col: Optional[int] = None,
            expand: bool = False,
            ellipsize: bool = False,
            xalign: float = 0.0,
        ):
            renderer = Gtk.CellRendererText()
            renderer.set_property("xalign", xalign)
            if ellipsize:
                renderer.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, renderer, text=col)
            if width is not None:
                column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
                column.set_fixed_width(width)
            column.set_resizable(True)
            column.set_sort_column_id(col if sort_col is None else sort_col)
            column.set_expand(expand)
            treeview.append_column(column)
            return column, renderer

        def _set_badge(self, label: Gtk.Label, key: str, text: str) -> None:
            style = label.get_style_context()
            for cls in BADGE_CLASSES:
                style.remove_class(cls)
            style.add_class("badge-" + key)
            label.set_text(text)

        # ---------- 已安装软件包页 ----------

        def _build_packages_page(self):
            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
            right = self._build_pkg_area()
            sidebar = self._build_sidebar()
            paned.pack1(sidebar, False, False)
            paned.pack2(right, True, True)
            paned.set_position(244)
            outer.pack_start(paned, True, True, 0)
            return outer

        def _build_sidebar(self):
            side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            side.set_size_request(238, -1)
            side.get_style_context().add_class("sidebar-panel")
            heading = Gtk.Label(label="视图", xalign=0)
            heading.get_style_context().add_class("sidebar-heading")
            heading.set_margin_start(14)
            heading.set_margin_end(14)
            heading.set_margin_top(12)
            heading.set_margin_bottom(6)
            side.pack_start(heading, False, False, 0)

            listbox = Gtk.ListBox()
            listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
            listbox.set_activate_on_single_click(True)
            for key, label in FILTERS:
                row = Gtk.ListBoxRow()
                row.get_style_context().add_class("sidebar-row")
                box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                icon = Gtk.Image.new_from_icon_name(
                    GROUP_ICONS.get(key, "view-list-symbolic"), Gtk.IconSize.MENU
                )
                text = Gtk.Label(label=label, xalign=0, hexpand=True)
                count = Gtk.Label(label="0", xalign=1)
                count.get_style_context().add_class("count-pill")
                box.pack_start(icon, False, False, 0)
                box.pack_start(text, True, True, 0)
                box.pack_start(count, False, False, 0)
                row.add(box)
                listbox.add(row)
                self._filter_rows[key] = row
                self._filter_count_labels[key] = count

            self._filter_listbox = listbox
            side.pack_start(listbox, False, False, 0)
            listbox.connect("row-selected", self._on_filter_selected)
            listbox.select_row(self._filter_rows["all"])

            return side

        def _build_pkg_area(self):
            area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            toolbar.set_margin_start(12)
            toolbar.set_margin_end(12)
            toolbar.set_margin_top(10)
            toolbar.set_margin_bottom(8)
            self.pkg_search = Gtk.SearchEntry()
            self.pkg_search.set_placeholder_text("在当前视图内搜索名称、版本、摘要或分区…")
            self.pkg_search.set_hexpand(True)
            self.pkg_search.connect("search-changed", self._on_pkg_search_changed)
            self.pkg_count_label = Gtk.Label(label="")
            self.pkg_count_label.get_style_context().add_class("muted")
            toolbar.pack_start(self.pkg_search, True, True, 0)
            toolbar.pack_end(self.pkg_count_label, False, False, 0)
            area.pack_start(toolbar, False, False, 0)

            self.pkg_store = Gtk.ListStore(
                str, str, str, str, str, str, int, str, str, str
            )
            self.pkg_filter = self.pkg_store.filter_new()
            self.pkg_filter.set_visible_func(self._pkg_visible_func)
            self.pkg_sort = Gtk.TreeModelSort.new_with_model(self.pkg_filter)
            self.pkg_sort.set_sort_column_id(PKG_COL_NAME, Gtk.SortType.ASCENDING)
            self.pkg_view = Gtk.TreeView(model=self.pkg_sort)
            self.pkg_view.set_headers_visible(True)
            self.pkg_view.set_enable_search(False)
            self.pkg_view.set_tooltip_column(PKG_COL_TOOLTIP)
            selection = self.pkg_view.get_selection()
            selection.set_mode(Gtk.SelectionMode.SINGLE)
            selection.connect("changed", self._on_pkg_selection_changed)
            self.pkg_view.connect(
                "button-press-event", self._on_pkg_view_button_press
            )

            self._append_text_column(
                self.pkg_view, "名称", PKG_COL_NAME, width=182, ellipsize=True
            )
            self._append_text_column(
                self.pkg_view, "版本", PKG_COL_VERSION, width=142, ellipsize=True
            )
            group_renderer = Gtk.CellRendererText()
            group_col = Gtk.TreeViewColumn("分类", group_renderer)
            group_col.set_cell_data_func(group_renderer, self._pkg_group_cell_data)
            group_col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            group_col.set_fixed_width(92)
            group_col.set_resizable(True)
            group_col.set_sort_column_id(PKG_COL_GROUP_KEY)
            self.pkg_view.append_column(group_col)
            self._append_text_column(
                self.pkg_view,
                "大小",
                PKG_COL_SIZE_TEXT,
                width=78,
                sort_col=PKG_COL_SIZE_KB,
                xalign=1.0,
            )
            self._append_text_column(
                self.pkg_view, "分区", PKG_COL_SECTION, width=104, ellipsize=True
            )
            self._append_text_column(
                self.pkg_view,
                "摘要",
                PKG_COL_SUMMARY,
                expand=True,
                ellipsize=True,
            )

            self.pkg_list_stack = Gtk.Stack()
            self.pkg_list_stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            loading = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=10,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            loading_spinner = Gtk.Spinner()
            loading_spinner.start()
            loading_text = Gtk.Label(label="正在读取 dpkg 与 apt 状态…")
            loading_text.get_style_context().add_class("muted")
            loading.pack_start(loading_spinner, False, False, 0)
            loading.pack_start(loading_text, False, False, 0)
            self.pkg_list_stack.add_named(loading, "loading")

            empty = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=8,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            empty_icon = Gtk.Image.new_from_icon_name(
                "edit-find-symbolic", Gtk.IconSize.DIALOG
            )
            self.pkg_empty_label = Gtk.Label(label="没有可显示的软件包")
            self.pkg_empty_label.get_style_context().add_class("empty-title")
            empty_sub = Gtk.Label(label="换一个关键词，或切换左侧视图。")
            empty_sub.get_style_context().add_class("empty-sub")
            empty.pack_start(empty_icon, False, False, 0)
            empty.pack_start(self.pkg_empty_label, False, False, 0)
            empty.pack_start(empty_sub, False, False, 0)
            self.pkg_list_stack.add_named(empty, "empty")

            table_page = Gtk.ScrolledWindow()
            table_page.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            table_page.set_shadow_type(Gtk.ShadowType.NONE)
            table_page.add(self.pkg_view)
            self.pkg_list_stack.add_named(table_page, "table")
            self.pkg_list_stack.set_visible_child_name("loading")

            self.pkg_detail_stack = self._build_pkg_detail()

            paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
            paned.set_wide_handle(True)
            paned.pack1(self.pkg_list_stack, True, True)
            paned.pack2(self.pkg_detail_stack, False, False)
            paned.set_position(440)
            area.pack_start(paned, True, True, 0)
            return area

        def _build_pkg_detail(self):
            stack = Gtk.Stack()
            stack.set_size_request(-1, 280)
            empty = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=8,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            icon = _brand_image(96)
            title = Gtk.Label(label="选择一个软件包查看详情")
            title.get_style_context().add_class("empty-title")
            subtitle = Gtk.Label(label="左侧切换视图，右侧搜索并选择软件包。")
            subtitle.get_style_context().add_class("empty-sub")
            empty.pack_start(icon, False, False, 0)
            empty.pack_start(title, False, False, 0)
            empty.pack_start(subtitle, False, False, 0)
            stack.add_named(empty, "empty")

            action_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            action_page.set_margin_start(14)
            action_page.set_margin_end(14)
            action_page.set_margin_top(10)
            self.btn_cleanup_action = Gtk.Button()
            self.btn_cleanup_action.set_halign(Gtk.Align.START)
            self.btn_cleanup_action.connect("clicked", self._on_cleanup_action)
            self.pkg_action_hint = Gtk.Label(xalign=0)
            self.pkg_action_hint.get_style_context().add_class("muted")
            action_page.pack_start(self.btn_cleanup_action, False, False, 0)
            action_page.pack_start(self.pkg_action_hint, False, False, 0)
            stack.add_named(action_page, "action")

            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            content.set_margin_start(14)
            content.set_margin_end(14)
            content.set_margin_top(10)
            content.set_margin_bottom(10)
            header = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.pkg_title = Gtk.Label(
                xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END
            )
            self.pkg_title.get_style_context().add_class("detail-title")
            self.pkg_badge = Gtk.Label()
            self.pkg_badge.get_style_context().add_class("badge")
            self.pkg_badge.set_valign(Gtk.Align.CENTER)
            title_row.pack_start(self.pkg_title, True, True, 0)
            title_row.pack_end(self.pkg_badge, False, False, 0)
            self.pkg_sub = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            self.pkg_sub.get_style_context().add_class("detail-sub")
            header.pack_start(title_row, False, False, 0)
            header.pack_start(self.pkg_sub, False, False, 0)
            content.pack_start(header, False, False, 0)

            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            self.btn_pkg_files = Gtk.Button(label="文件清单")
            self.btn_pkg_files.set_tooltip_text("查看该软件包安装到系统的文件列表")
            self.btn_pkg_mark = Gtk.Button(label="改为自动安装")
            self.btn_pkg_mark.set_tooltip_text("修改 apt 的手动/自动标记")
            self.btn_pkg_hold = Gtk.Button(label="锁定版本")
            self.btn_pkg_hold.set_tooltip_text("锁定或解除锁定该软件包的版本")
            self.btn_pkg_remove = Gtk.Button(label="卸载…")
            self.btn_pkg_remove.set_tooltip_text("apt-get remove：卸载但保留配置")
            self.btn_pkg_purge = Gtk.Button(label="彻底卸载…")
            self.btn_pkg_purge.get_style_context().add_class("destructive-action")
            self.btn_pkg_purge.set_tooltip_text("apt-get purge：卸载并删除配置")
            self.btn_pkg_files.connect("clicked", self._on_pkg_files)
            self.btn_pkg_mark.connect("clicked", self._on_pkg_toggle_mark)
            self.btn_pkg_hold.connect("clicked", self._on_pkg_toggle_hold)
            self.btn_pkg_remove.connect("clicked", self._on_pkg_remove)
            self.btn_pkg_purge.connect("clicked", self._on_pkg_purge)
            for button in (
                self.btn_pkg_files,
                self.btn_pkg_mark,
                self.btn_pkg_hold,
                self.btn_pkg_remove,
                self.btn_pkg_purge,
            ):
                actions.pack_start(button, False, False, 0)
            content.pack_start(actions, False, False, 0)
            content.pack_start(
                Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL),
                False,
                False,
                2,
            )

            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_shadow_type(Gtk.ShadowType.NONE)
            scrolled.set_vexpand(True)
            grid = Gtk.Grid(column_spacing=16, row_spacing=5)
            grid.set_margin_start(2)
            grid.set_margin_end(2)
            grid.set_margin_top(4)
            grid.set_margin_bottom(4)
            fields = [
                ("status", "状态"),
                ("reason", "判断依据"),
                ("priority", "优先级"),
                ("section", "分区"),
                ("size", "大小"),
                ("arch", "架构"),
                ("source", "来源包"),
                ("maintainer", "维护者"),
                ("homepage", "主页"),
                ("depends", "依赖"),
                ("rdepends", "被依赖"),
                ("recent", "最近变动"),
                ("description", "描述"),
            ]
            for index, (key, caption) in enumerate(fields):
                caption_label = Gtk.Label(label=caption, xalign=0, yalign=0)
                caption_label.get_style_context().add_class("detail-caption")
                caption_label.set_size_request(66, -1)
                value_label = Gtk.Label(xalign=0, yalign=0)
                value_label.set_line_wrap(True)
                value_label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
                value_label.set_selectable(True)
                value_label.set_hexpand(True)
                value_label.set_max_width_chars(80)
                value_label.get_style_context().add_class("detail-value")
                grid.attach(caption_label, 0, index, 1, 1)
                grid.attach(value_label, 1, index, 1, 1)
                self._pkg_field_labels[key] = value_label
            scrolled.add(grid)
            content.pack_start(scrolled, True, True, 0)
            stack.add_named(content, "content")
            stack.set_visible_child_name("empty")
            return stack

        def _pkg_group_cell_data(self, column, cell, model, treeiter, data=None):
            group_key = model.get_value(treeiter, PKG_COL_GROUP_KEY)
            cell.set_property("text", model.get_value(treeiter, PKG_COL_GROUP_LABEL))
            cell.set_property(
                "foreground",
                self._palette.get(group_key + "_color", self._palette["unknown_color"]),
            )

        def _pkg_visible_func(self, model, treeiter, data=None):
            group = model.get_value(treeiter, PKG_COL_GROUP_KEY)
            if self._filter_key == "all":
                if group == "residual" and not self._search_text:
                    return False
            elif group != self._filter_key:
                return False
            query = self._search_text
            if not query:
                return True
            for col in (
                PKG_COL_KEY,
                PKG_COL_NAME,
                PKG_COL_VERSION,
                PKG_COL_SECTION,
                PKG_COL_SUMMARY,
            ):
                value = model.get_value(treeiter, col)
                if value and query in value.casefold():
                    return True
            return False

        def _pkg_matches(self, pkg: PackageRecord) -> bool:
            if self._filter_key == "all":
                if pkg.is_residual and not self._search_text:
                    return False
            elif pkg.group != self._filter_key:
                return False
            query = self._search_text
            if not query:
                return True
            for value in (pkg.key, pkg.name, pkg.version, pkg.section, pkg.summary):
                if value and query in value.casefold():
                    return True
            return False

        def _refilter_packages(self) -> None:
            if not hasattr(self, "pkg_filter"):
                return
            self.pkg_filter.refilter()
            if self._selected_key:
                pkg = self._pkg_by_key.get(self._selected_key)
                if pkg is None or not self._pkg_matches(pkg):
                    self.pkg_view.get_selection().unselect_all()
            self._update_pkg_list_state()

        def _update_pkg_list_state(self) -> None:
            count = self.pkg_sort.iter_n_children(None) if hasattr(self, "pkg_sort") else 0
            total = sum(1 for p in self._packages if p.is_installed)
            if hasattr(self, "pkg_count_label"):
                label = dict(FILTERS).get(self._filter_key, self._filter_key)
                if self._search_text:
                    self.pkg_count_label.set_text(
                        f"{label} · 搜索“{self._search_text[:16]}”：显示 {count} 项"
                    )
                else:
                    self.pkg_count_label.set_text(
                        f"{label}：显示 {count} 项 · 已安装 {total}"
                    )
            if not hasattr(self, "pkg_list_stack"):
                return
            if self._pkg_loading or (
                not self._packages_ready and self._pkg_error is None
            ):
                self.pkg_list_stack.set_visible_child_name("loading")
                return
            if count == 0:
                if self._pkg_error:
                    self.pkg_empty_label.set_text("读取软件包数据失败")
                elif self._search_text:
                    self.pkg_empty_label.set_text(
                        f"没有匹配 “{self._search_text[:24]}” 的软件包"
                    )
                else:
                    label = dict(FILTERS).get(self._filter_key, self._filter_key)
                    self.pkg_empty_label.set_text(f"“{label}”分类下没有软件包")
                self.pkg_list_stack.set_visible_child_name("empty")
            else:
                self.pkg_list_stack.set_visible_child_name("table")

        def _on_filter_selected(self, listbox, row) -> None:
            if row is None:
                return
            key = None
            for filter_key, filter_row in self._filter_rows.items():
                if filter_row is row:
                    key = filter_key
                    break
            if key is None:
                return
            self._filter_key = key
            self._update_pkg_action_bar()
            self._refilter_packages()

        def _update_pkg_action_bar(self) -> None:
            if not hasattr(self, "btn_cleanup_action"):
                return
            if self._filter_key == "auto":
                self.btn_cleanup_action.set_label("清理孤立依赖…")
                self.btn_cleanup_action.set_tooltip_text("移除不再被需要的自动安装包")
                self.pkg_action_hint.set_text(
                    "移除不再被需要的自动安装包"
                )
            elif self._filter_key == "residual":
                self.btn_cleanup_action.set_label("清理全部配置残留…")
                self.btn_cleanup_action.set_tooltip_text(
                    "清除 dpkg 保留的全部配置，不卸载已安装软件"
                )
                self.pkg_action_hint.set_text(
                    "清除 dpkg 保留的全部配置，不卸载已安装软件"
                )
            if self._selected_key:
                return
            if self._filter_key in ("auto", "residual"):
                self.pkg_detail_stack.set_visible_child_name("action")
            else:
                self.pkg_detail_stack.set_visible_child_name("empty")

        def _on_cleanup_action(self, *args) -> None:
            if self._filter_key == "auto":
                self._on_autoremove(*args)
            elif self._filter_key == "residual":
                self._on_purge_all_residual(*args)

        def _on_pkg_view_button_press(self, widget, event) -> bool:
            if event.type != Gdk.EventType.BUTTON_PRESS or event.button != 1:
                return False
            selection = widget.get_selection()
            model, selected = selection.get_selected()
            if selected is None:
                return False
            hit = widget.get_path_at_pos(int(event.x), int(event.y))
            if hit is not None and hit[0] == model.get_path(selected):
                selection.unselect_all()
                return True
            return False

        def _on_pkg_search_changed(self, entry) -> None:
            self._search_text = entry.get_text().strip().casefold()
            self._refilter_packages()

        def _on_pkg_selection_changed(self, selection) -> None:
            model, treeiter = selection.get_selected()
            if treeiter is None:
                self._show_pkg_detail(None)
            else:
                self._show_pkg_detail(model.get_value(treeiter, PKG_COL_KEY))

        def _select_pkg_key(self, key: str) -> bool:
            treeiter = self.pkg_sort.get_iter_first()
            while treeiter is not None:
                if self.pkg_sort.get_value(treeiter, PKG_COL_KEY) == key:
                    path = self.pkg_sort.get_path(treeiter)
                    self.pkg_view.get_selection().select_path(path)
                    self.pkg_view.scroll_to_cell(path, None, False, 0.0, 0.0)
                    return True
                treeiter = self.pkg_sort.iter_next(treeiter)
            return False

        def _update_sidebar_counts(self) -> None:
            counts = {key: 0 for key, _ in FILTERS}
            for pkg in self._packages:
                if pkg.is_installed:
                    counts["all"] += 1
                    counts[pkg.group] = counts.get(pkg.group, 0) + 1
                elif pkg.is_residual:
                    counts["residual"] += 1
            for key, label in self._filter_count_labels.items():
                label.set_text(str(counts.get(key, 0)))
            if hasattr(self, "btn_cleanup_action"):
                self.btn_cleanup_action.set_sensitive(
                    self._filter_key != "residual"
                    or counts.get("residual", 0) > 0
                )

        def _update_status_bar(self) -> None:
            if not hasattr(self, "status_label"):
                return
            ctx = self._ctx
            if ctx is None:
                self.status_label.set_text("尚未读取软件包数据")
                return
            parts = []
            if ctx.has_initial:
                parts.append(f"初始清单 {ctx.initial_count} 项")
            else:
                parts.append("无初始清单（推断模式）")
            if ctx.manual_known:
                parts.append(f"手动标记：{ctx.manual_source}")
            else:
                parts.append("手动标记不可用")
            parts.append(f"apt 历史 {ctx.history_files} 个日志文件")
            parts.append("更新于 " + time.strftime("%H:%M:%S"))
            if ctx.warnings:
                parts.append(f"{len(ctx.warnings)} 条提示（悬停查看）")
            self.status_label.set_text(" · ".join(parts))
            self.status_label.set_tooltip_text(
                "\n".join(ctx.warnings) if ctx.warnings else None
            )

        # ---------- 软件包加载与刷新 ----------

        def _refresh_all(self, select_key: Optional[str] = None) -> None:
            if self._pkg_loading or self._closing:
                return
            if select_key is None:
                select_key = self._selected_key
            self._pkg_loading = True
            self._update_busy_ui()
            if hasattr(self, "pkg_list_stack"):
                self.pkg_list_stack.set_visible_child_name("loading")
            thread = threading.Thread(
                target=self._load_packages_worker, args=(select_key,), daemon=True
            )
            thread.start()

        def _load_packages_worker(self, select_key: Optional[str]) -> None:
            try:
                packages, ctx = load_snapshot()
                error = None
            except Exception as exc:
                logging.exception("读取软件包数据失败")
                packages, ctx, error = [], None, str(exc)
            GLib.idle_add(self._on_packages_loaded, packages, ctx, error, select_key)

        def _on_packages_loaded(self, packages, ctx, error, select_key) -> bool:
            if self._closing:
                return False
            self._pkg_loading = False
            self._update_busy_ui()
            if error:
                self._pkg_error = error
                self._packages_ready = False
                self._ctx = None
                self._packages = []
                self._pkg_by_key = {}
                self.pkg_store.clear()
                self._update_sidebar_counts()
                self._update_status_bar()
                self._refilter_packages()
                self._show_pkg_detail(None)
                self._refresh_library_states()
                self._show_error("读取软件包数据失败", error)
                return False
            self._pkg_error = None
            self._ctx = ctx
            self._packages = packages
            self._pkg_by_key = {pkg.key: pkg for pkg in packages}
            self._packages_ready = True
            self.pkg_store.clear()
            for pkg in packages:
                group_label = GROUP_LABELS.get(pkg.group, pkg.group)
                tooltip = (
                    f"{group_label}（置信度："
                    f"{CONFIDENCE_LABELS.get(pkg.confidence, pkg.confidence)}）\n"
                    f"{pkg.reason}"
                )
                if pkg.is_held:
                    tooltip += "\n版本已锁定"
                self.pkg_store.append(
                    [
                        pkg.key,
                        pkg.name,
                        pkg.version,
                        group_label,
                        pkg.group,
                        human_size(pkg.size_kb * 1024),
                        pkg.size_kb,
                        pkg.section or "—",
                        pkg.summary or "—",
                        tooltip,
                    ]
                )
            self._update_sidebar_counts()
            self._update_status_bar()
            self._refilter_packages()
            if select_key:
                pkg = self._pkg_by_key.get(select_key)
                if pkg is not None and self._pkg_matches(pkg):
                    self._select_pkg_key(select_key)
                else:
                    self._show_pkg_detail(None)
            else:
                self._show_pkg_detail(None)
            self._refresh_library_states()
            return False

        def _current_pkg(self) -> Optional[PackageRecord]:
            if not self._selected_key:
                return None
            return self._pkg_by_key.get(self._selected_key)

        def _pkg_description(self, key: str) -> str:
            if key in self._desc_cache:
                return self._desc_cache[key]
            try:
                out = _run([require_tool("dpkg-query"), "-s", key], timeout=15)
                fields = parse_control_fields(out)
                desc = fields.get("Description") or "（无描述）"
            except DebManagerError as exc:
                desc = f"无法读取描述：{exc}"
            self._desc_cache[key] = desc
            return desc

        def _desc_worker(self, key: str) -> None:
            text = self._pkg_description(key)
            GLib.idle_add(self._on_desc_ready, key, text)

        def _on_desc_ready(self, key: str, text: str) -> bool:
            self._desc_pending.discard(key)
            if self._closing or self._selected_key != key:
                return False
            label = self._pkg_field_labels.get("description")
            if label is not None:
                label.set_text(text)
            return False

        def _show_pkg_detail(self, key: Optional[str]) -> None:
            pkg = self._pkg_by_key.get(key) if key else None
            if pkg is None:
                self._selected_key = None
                self._set_pkg_buttons(None)
                self._update_pkg_action_bar()
                return
            self._selected_key = key
            self.pkg_title.set_text(pkg.name)
            if pkg.key != pkg.name:
                sub = f"{pkg.version} · {pkg.arch} · {pkg.key}"
            else:
                sub = f"{pkg.version} · {pkg.arch}"
            self.pkg_sub.set_text(sub)
            self._set_badge(
                self.pkg_badge, pkg.group, GROUP_LABELS.get(pkg.group, pkg.group)
            )
            status_parts = []
            words = pkg.status_text.split()
            state_word = words[2] if len(words) >= 3 else ""
            if pkg.is_residual:
                status_parts.append("已卸载（仅保留配置）")
            elif pkg.is_installed:
                status_parts.append("已安装")
                if state_word and state_word != "installed":
                    status_parts.append(f"dpkg 状态：{state_word}")
                if pkg.is_held:
                    status_parts.append("版本已锁定")
                if self._ctx and self._ctx.manual_known:
                    status_parts.append("手动标记" if pkg.manual else "自动标记")
            else:
                status_parts.append("未安装")
            labels = self._pkg_field_labels
            labels["status"].set_text(" · ".join(status_parts))
            labels["reason"].set_text(
                f"{pkg.reason}（置信度："
                f"{CONFIDENCE_LABELS.get(pkg.confidence, pkg.confidence)}）"
            )
            labels["priority"].set_text(pkg.priority or "—")
            labels["section"].set_text(pkg.section or "—")
            labels["size"].set_text(human_size(pkg.size_kb * 1024))
            labels["arch"].set_text(pkg.arch or "—")
            source = " ".join(x for x in (pkg.source_pkg, pkg.source_version) if x)
            labels["source"].set_text(source or "—")
            labels["maintainer"].set_text(pkg.maintainer or "—")
            labels["homepage"].set_text(pkg.homepage or "—")
            labels["depends"].set_text(pkg.depends or "—")
            labels["recent"].set_text(
                pkg.history.summary() if pkg.history else "apt 历史日志未覆盖"
            )
            if pkg.key in self._desc_cache:
                labels["description"].set_text(self._desc_cache[pkg.key])
            else:
                labels["description"].set_text("读取中…")
                self._schedule_desc(pkg.key)
            if pkg.is_residual:
                labels["rdepends"].set_text("—")
            else:
                deps_text = self._rdep_cache.get(pkg.name)
                if deps_text is not None:
                    labels["rdepends"].set_text(deps_text)
                else:
                    labels["rdepends"].set_text("计算中…")
                    self._schedule_rdep(pkg.name, pkg.key)
            self._set_pkg_buttons(pkg)
            self.pkg_detail_stack.set_visible_child_name("content")

        def _schedule_desc(self, key: str) -> None:
            self._desc_wanted = key
            if self._desc_timer_id is not None:
                GLib.source_remove(self._desc_timer_id)
            self._desc_timer_id = GLib.timeout_add(180, self._start_desc)

        def _start_desc(self) -> bool:
            self._desc_timer_id = None
            key = self._desc_wanted
            if (
                self._closing
                or not key
                or self._selected_key != key
                or key in self._desc_cache
                or key in self._desc_pending
            ):
                return False
            self._desc_pending.add(key)
            threading.Thread(
                target=self._desc_worker, args=(key,), daemon=True
            ).start()
            return False

        def _schedule_rdep(self, name: str, key: str) -> None:
            self._rdep_wanted = (name, key)
            if self._rdep_timer_id is not None:
                GLib.source_remove(self._rdep_timer_id)
            self._rdep_timer_id = GLib.timeout_add(280, self._start_rdep)

        def _start_rdep(self) -> bool:
            self._rdep_timer_id = None
            wanted = self._rdep_wanted
            if self._closing or not wanted:
                return False
            name, key = wanted
            if (
                self._selected_key != key
                or name in self._rdep_cache
                or name in self._rdep_pending
            ):
                return False
            self._rdep_pending.add(name)
            threading.Thread(
                target=self._rdep_worker, args=(name, key), daemon=True
            ).start()
            return False

        def _set_pkg_buttons(self, pkg: Optional[PackageRecord]) -> None:
            installed = bool(pkg and pkg.is_installed)
            residual = bool(pkg and pkg.is_residual)
            self.btn_pkg_files.set_sensitive(installed)
            self.btn_pkg_remove.set_sensitive(installed)
            self.btn_pkg_purge.set_sensitive(installed or residual)
            self.btn_pkg_purge.set_label("彻底卸载…" if installed else "清除配置残留…")
            manual_known = bool(self._ctx and self._ctx.manual_known)
            self.btn_pkg_mark.set_sensitive(installed and manual_known)
            self.btn_pkg_hold.set_sensitive(installed)
            if pkg is not None:
                self.btn_pkg_mark.set_label(
                    "改为自动安装" if pkg.manual else "改为手动安装"
                )
                self.btn_pkg_hold.set_label("解除锁定" if pkg.is_held else "锁定版本")

        def _rdep_worker(self, name: str, key: str) -> None:
            try:
                out = _run(
                    [
                        require_tool("apt-cache"),
                        "rdepends",
                        "--installed",
                        "--no-recommends",
                        "--no-suggests",
                        "--no-conflicts",
                        "--no-breaks",
                        "--no-replaces",
                        "--no-enhances",
                        name,
                    ],
                    timeout=30,
                )
                text = format_rdepends(parse_rdepends(out))
            except DebManagerError as exc:
                text = f"无法获取：{exc}"
            GLib.idle_add(self._on_rdep_ready, name, key, text)

        def _on_rdep_ready(self, name: str, key: str, text: str) -> bool:
            self._rdep_pending.discard(name)
            self._rdep_cache[name] = text
            if not self._closing and self._selected_key == key:
                label = self._pkg_field_labels.get("rdepends")
                if label is not None:
                    label.set_text(text)
            return False

        # ---------- 已安装软件包操作 ----------

        def _command_preview(self, op: str, args: list[str]) -> Optional[str]:
            try:
                return shorten_middle(
                    shlex.join(build_privileged_command(op, args)), 220
                )
            except (PrivilegedRequestError, DebManagerError) as exc:
                self._show_error("无法执行", str(exc))
                return None

        def _on_pkg_remove(self, *args) -> None:
            pkg = self._current_pkg()
            if not pkg or not pkg.is_installed or self._operation_running:
                return
            preview = self._command_preview("remove", [pkg.key])
            if preview is None:
                return
            extra = (
                "注意：该包属于系统原生软件，移除可能影响桌面或系统组件。"
                if pkg.group == "system"
                else "依赖由 APT 解析，可能同时移除依赖它的其他软件包。"
            )
            if not self._confirm(
                "卸载软件包",
                f"卸载 {pkg.name}？",
                f"将执行：{preview}\n{extra}",
                ok_label="卸载",
                destructive=True,
            ):
                return
            self._start_operation(
                f"卸载 {pkg.name}",
                f"正在卸载 {pkg.name}（保留配置文件）…",
                "remove",
                [pkg.key],
                keep_open=True,
                on_success=self._refresh_all,
            )

        def _on_pkg_purge(self, *args) -> None:
            pkg = self._current_pkg()
            if (
                not pkg
                or not (pkg.is_installed or pkg.is_residual)
                or self._operation_running
                or self._bg_tasks > 0
            ):
                return
            key, name = pkg.key, pkg.name
            listing_key = key if pkg.is_installed else ""

            def work():
                listing = self._package_file_listing(listing_key) if listing_key else ""
                identities = package_identities(name, listing)
                sim = self._simulate_purge([key])
                return identities, sim

            self._run_background(
                work,
                done=lambda result: self._prompt_purge(pkg, result[0], result[1]),
                label=f"准备彻底卸载 {name}",
            )

        def _prompt_purge(
            self,
            pkg: PackageRecord,
            identities: dict[str, object],
            sim: dict[str, object],
        ) -> None:
            if self._closing:
                return
            preview = self._command_preview("purge", [pkg.key])
            if preview is None:
                return
            if pkg.is_residual:
                primary = f"清除 {pkg.name} 的配置残留？"
                extra = "该软件本体已经卸载，此操作只删除 dpkg 保留的配置文件。"
                ok_label = "清除配置"
            else:
                primary = f"彻底卸载 {pkg.name}？"
                extra = "将同时删除该包的配置文件；成功后扫描并列出用户目录残留（需再次勾选确认才会清理）。"
                if pkg.group == "system":
                    extra += "\n注意：该包属于系统原生软件，移除可能影响桌面或系统组件。"
                ok_label = "彻底卸载"
            sim_text = self._format_simulation(sim)
            if sim_text:
                extra += "\n" + sim_text
            if not self._confirm(
                "彻底卸载",
                primary,
                f"将执行：{preview}\n{extra}",
                ok_label=ok_label,
                destructive=True,
            ):
                return
            self._start_operation(
                f"彻底卸载 {pkg.name}",
                f"正在彻底卸载 {pkg.name}…",
                "purge",
                [pkg.key],
                keep_open=False,
                on_success=lambda: self._after_purge(pkg.name, identities),
            )

        def _package_file_listing(self, key: str) -> str:
            try:
                return _run([require_tool("dpkg"), "-L", key], timeout=30)
            except DebManagerError:
                return ""

        def _simulate_purge(self, keys: list[str]) -> dict[str, object]:
            try:
                out = _run(
                    [require_tool("apt-get"), "-s", "purge", *keys],
                    timeout=60,
                    env=simulation_env(),
                )
            except DebManagerError as exc:
                return {"removed": [], "freed": "", "error": str(exc)}
            return parse_apt_simulation(out)

        def _format_simulation(self, sim: dict[str, object]) -> str:
            if sim.get("error"):
                return f"（模拟预览失败：{sim['error']}）"
            removed = sim.get("removed") or []
            lines: list[str] = []
            if removed:
                names = [f"{name}" for _action, name in removed]
                shown = "、".join(names[:10])
                if len(names) > 10:
                    shown += f" … 共 {len(names)} 个"
                lines.append(f"模拟将移除：{shown}")
            else:
                lines.append("模拟预览：没有需要额外移除的包。")
            if sim.get("freed"):
                lines.append(f"空间变化：{sim['freed']}")
            return "\n".join(lines)

        def _after_purge(self, pkg_name: str, identities: dict[str, object]) -> None:
            self._refresh_all()

            def worker() -> None:
                try:
                    user_items = scan_user_residue(pkg_name, identities)
                    root_items = scan_root_residue(pkg_name)
                    processes = find_processes_using(
                        [item.path for item in user_items + root_items]
                    )
                except Exception as exc:
                    logging.exception("扫描卸载残留失败")
                    GLib.idle_add(
                        self._show_info,
                        "残留扫描失败",
                        f"卸载已完成，但扫描用户目录失败：{exc}",
                    )
                    return
                GLib.timeout_add(
                    600,
                    self._show_residue_dialog,
                    pkg_name,
                    user_items,
                    root_items,
                    processes,
                )

            threading.Thread(target=worker, daemon=True).start()

        def _show_residue_dialog(
            self,
            pkg_name: str,
            user_items: list[ResidueItem],
            root_items: list[ResidueItem],
            processes: list[str],
        ) -> bool:
            if self._closing:
                return False
            if not user_items and not root_items:
                self._show_info(
                    "用户级残留",
                    f"没有发现 {pkg_name} 在用户目录或 /etc 下的残留。",
                )
                return False
            dialog = Gtk.Dialog(title=f"用户级残留 · {pkg_name}", transient_for=self, modal=True)
            dialog.set_default_size(860, 560)
            dialog.set_position(Gtk.WindowPosition.CENTER_ON_PARENT)
            try:
                dialog.set_type_hint(Gdk.WindowTypeHint.DIALOG)
                dialog.set_skip_taskbar_hint(True)
            except Exception:
                pass
            _set_brand_window_icon(dialog)
            dialog.add_button("保留全部", Gtk.ResponseType.CANCEL)
            ok_button = dialog.add_button("清理所选…", Gtk.ResponseType.OK)
            ok_button.get_style_context().add_class("destructive-action")
            area = dialog.get_content_area()
            area.set_spacing(8)
            area.set_margin_start(14)
            area.set_margin_end(14)
            area.set_margin_top(12)
            area.set_margin_bottom(12)
            head = Gtk.Label(
                label=(
                    f"{pkg_name} 已处理。以下路径不在 dpkg 管理范围内，"
                    "勾选后才会清理（用户文件移入回收站，可恢复）。"
                ),
                xalign=0,
            )
            head.set_line_wrap(True)
            area.pack_start(head, False, False, 0)
            if processes:
                warn = Gtk.Label(
                    label="相关进程仍在运行（不会自动结束，建议先退出）：\n"
                    + "\n".join(processes[:10]),
                    xalign=0,
                )
                warn.get_style_context().add_class("error-text")
                warn.set_line_wrap(True)
                area.pack_start(warn, False, False, 0)

            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_vexpand(True)
            body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            rows: list[tuple[Gtk.CheckButton, ResidueItem, bool]] = []

            def add_section(title: str) -> None:
                label = Gtk.Label(label=title, xalign=0)
                label.get_style_context().add_class("card-title")
                body.pack_start(label, False, False, 0)

            def add_rows(items: list[ResidueItem], is_root: bool) -> None:
                for item in items:
                    check = Gtk.CheckButton()
                    check.set_active(item.confidence == "high")
                    check.set_valign(Gtk.Align.START)
                    check.set_margin_top(3)
                    confidence = CONFIDENCE_LABELS.get(item.confidence, item.confidence)
                    detail = (
                        f"{human_size(item.size_bytes)} · {item.kind} · "
                        f"置信度：{confidence} · {item.evidence}"
                    )
                    text = Gtk.Label(
                        label=f"{item.path}\n{detail}", xalign=0
                    )
                    text.set_selectable(True)
                    text.set_line_wrap(True)
                    text.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
                    row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                    row.set_margin_top(3)
                    row.set_margin_bottom(3)
                    row.pack_start(check, False, False, 0)
                    row.pack_start(text, True, True, 0)
                    body.pack_start(row, False, False, 0)
                    rows.append((check, item, is_root))

            if user_items:
                add_section(f"用户目录（{len(user_items)} 项）")
                add_rows(user_items, False)
            if root_items:
                add_section(f"系统目录 /etc（{len(root_items)} 项，需 pkexec 管理员确认）")
                for item in root_items:
                    item.selected = True
                add_rows(root_items, True)
            scrolled.add(body)
            area.pack_start(scrolled, True, True, 0)
            dialog.show_all()
            try:
                response = dialog.run()
                selected_user = [
                    item.path
                    for check, item, root in rows
                    if check.get_active() and not root
                ]
                selected_root = [
                    item.path
                    for check, item, root in rows
                    if check.get_active() and root
                ]
            finally:
                dialog.destroy()
            if response != Gtk.ResponseType.OK:
                return False
            if not selected_user and not selected_root:
                self._show_info("用户级残留", "没有勾选任何条目，已保留全部残留。")
                return False
            self._apply_residue_cleanup(pkg_name, selected_user, selected_root)
            return False

        def _apply_residue_cleanup(
            self,
            pkg_name: str,
            selected_user: list[str],
            selected_root: list[str],
        ) -> None:
            def after_trash(result) -> None:
                trashed, failed = result
                remaining: list[str] = [f"{p}：{reason}" for p, reason in failed]
                if trashed:
                    self.status_label.set_text(
                        f"已移入回收站 {len(trashed)} 项（{pkg_name}）"
                    )
                if selected_root:
                    try:
                        cmd = build_privileged_command(
                            "clean-root-residue", selected_root
                        )
                        preview = shorten_middle(shlex.join(cmd), 220)
                    except (PrivilegedRequestError, DebManagerError) as exc:
                        self._show_error("无法清理系统残留", str(exc))
                        remaining.append(f"系统残留：{exc}")
                        preview = ""
                    if preview and self._confirm(
                        "清理系统残留",
                        f"删除 /etc 下 {len(selected_root)} 个系统残留文件？",
                        f"将执行：{preview}",
                        ok_label="删除",
                        destructive=True,
                    ):
                        self._start_operation(
                            f"清理 {pkg_name} 系统残留",
                            "正在删除 /etc 下的系统残留文件…",
                            "clean-root-residue",
                            selected_root,
                            keep_open=False,
                        )
                if remaining:
                    self._show_info(
                        "清理未全部完成",
                        "以下项目未清理（卸载结果不受影响）：\n\n"
                        + "\n".join(remaining[:20]),
                    )

            if selected_user:
                self._run_background(
                    lambda: trash_user_residue(selected_user),
                    done=after_trash,
                    failed=lambda exc: after_trash(
                        ([], [(p, str(exc)) for p in selected_user])
                    ),
                    label="移入回收站",
                )
            else:
                after_trash(([], []))

        def _on_pkg_toggle_mark(self, *args) -> None:
            pkg = self._current_pkg()
            if (
                not pkg
                or not pkg.is_installed
                or not self._ctx
                or not self._ctx.manual_known
                or self._operation_running
            ):
                return
            if pkg.manual:
                op = "mark-auto"
                primary = f"把 {pkg.name} 标记为自动安装？"
                extra = "自动安装的包在不再被需要时，可能被 apt autoremove 清理。"
                ok_label = "改为自动安装"
                headline = f"正在把 {pkg.name} 标记为自动安装…"
            else:
                op = "mark-manual"
                primary = f"把 {pkg.name} 标记为手动安装？"
                extra = "手动标记的包不会被 apt autoremove 自动清理。"
                ok_label = "改为手动安装"
                headline = f"正在把 {pkg.name} 标记为手动安装…"
            preview = self._command_preview(op, [pkg.key])
            if preview is None:
                return
            if not self._confirm(
                "修改安装标记", primary, f"将执行：{preview}\n{extra}", ok_label=ok_label
            ):
                return
            self._start_operation(
                f"标记 {pkg.name}",
                headline,
                op,
                [pkg.key],
                keep_open=False,
                on_success=self._refresh_all,
            )

        def _on_pkg_toggle_hold(self, *args) -> None:
            pkg = self._current_pkg()
            if not pkg or not pkg.is_installed or self._operation_running:
                return
            if pkg.is_held:
                op = "unhold"
                primary = f"解除 {pkg.name} 的版本锁定？"
                extra = "解除后 apt 可以再次自动升级它。"
                ok_label = "解除锁定"
                headline = f"正在解除 {pkg.name} 的版本锁定…"
            else:
                op = "hold"
                primary = f"锁定 {pkg.name} 的当前版本？"
                extra = "锁定后 apt 不会自动升级该包。"
                ok_label = "锁定版本"
                headline = f"正在锁定 {pkg.name} 的版本…"
            preview = self._command_preview(op, [pkg.key])
            if preview is None:
                return
            if not self._confirm(
                "版本锁定", primary, f"将执行：{preview}\n{extra}", ok_label=ok_label
            ):
                return
            self._start_operation(
                f"锁定 {pkg.name}",
                headline,
                op,
                [pkg.key],
                keep_open=False,
                on_success=self._refresh_all,
            )

        def _on_pkg_files(self, *args) -> None:
            pkg = self._current_pkg()
            if not pkg or not pkg.is_installed or self._bg_tasks > 0:
                return
            key, name = pkg.key, pkg.name

            def work():
                try:
                    return _run([require_tool("dpkg"), "-L", key], timeout=30)
                except DebManagerError as exc:
                    return f"无法读取文件清单：{exc}"

            self._run_background(
                work,
                done=lambda out: self._show_text_dialog(
                    f"文件清单 · {name}", out, mono=True
                ),
                label=f"读取 {name} 文件清单",
            )

        def _on_autoremove(self, *args) -> None:
            if self._operation_running or self._pkg_loading or self._bg_tasks > 0:
                return

            def work():
                names: list[str] = []
                note = ""
                try:
                    out = _run(
                        [require_tool("apt-get"), "-s", "autoremove", "--purge"],
                        timeout=60,
                        env=simulation_env(),
                    )
                    names = parse_autoremove_preview(out)
                except DebManagerError as exc:
                    note = f"\n（无法预演自动清理：{exc}）"
                return names, note

            self._run_background(
                work,
                done=lambda result: self._prompt_autoremove(result[0], result[1]),
                label="预演清理孤立依赖",
            )

        def _prompt_autoremove(self, names: list[str], note: str) -> None:
            if self._closing:
                return
            if not names and not note:
                self._show_info("清理孤立依赖", "当前没有可清理的孤立依赖。")
                return
            cmd_preview = self._command_preview("autoremove", [])
            if cmd_preview is None:
                return
            if names:
                shown = "、".join(names[:15])
                if len(names) > 15:
                    shown += f" … 等 {len(names)} 个"
                primary = f"清理 {len(names)} 个孤立依赖？"
                secondary = (
                    f"将移除不再被需要的自动安装包：\n{shown}\n"
                    "并同时清除它们的配置。"
                )
            else:
                primary = "清理孤立依赖？"
                secondary = "将运行 apt-get -y autoremove --purge。"
            secondary += f"\n命令：{cmd_preview}{note}"
            if not self._confirm(
                "清理孤立依赖",
                primary,
                secondary,
                ok_label="清理",
                destructive=True,
            ):
                return
            self._start_operation(
                "清理孤立依赖",
                "正在移除不再被需要的自动安装包…",
                "autoremove",
                [],
                keep_open=True,
                on_success=self._refresh_all,
            )

        def _on_purge_all_residual(self, *args) -> None:
            if self._operation_running or self._pkg_loading or self._bg_tasks > 0:
                return
            if not self._packages_ready:
                return
            keys = [pkg.key for pkg in self._packages if pkg.is_residual]
            if not keys:
                self._show_info("清理配置残留", "当前没有配置残留。")
                return
            names = [pkg.name for pkg in self._packages if pkg.is_residual]
            self._run_background(
                lambda: self._simulate_purge(keys),
                done=lambda sim: self._prompt_purge_all(keys, names, sim),
                label="预演清理全部配置残留",
            )

        def _prompt_purge_all(
            self, keys: list[str], names: list[str], sim: dict[str, object]
        ) -> None:
            if self._closing:
                return
            preview = self._command_preview("purge-many", keys)
            if preview is None:
                return
            shown = "、".join(names)
            if len(shown) > 500:
                shown = shown[:500] + "…"
            secondary = (
                f"将清除以下 {len(keys)} 个包的 dpkg 配置文件：\n{shown}\n"
                f"{self._format_simulation(sim)}\n命令：{preview}\n"
                "只删除 dpkg 记录的配置文件，不影响已安装软件。"
            )
            if not self._confirm(
                "清理全部配置残留",
                f"清除全部 {len(keys)} 个配置残留？",
                secondary,
                ok_label="全部清除",
                destructive=True,
            ):
                return
            self._start_operation(
                "清理全部配置残留",
                f"正在清除 {len(keys)} 个配置残留…",
                "purge-many",
                keys,
                keep_open=True,
                on_success=self._refresh_all,
            )

        # ---------- 用户 DEB 库页 ----------

        def _build_library_page(self):
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            page.drag_dest_set(
                Gtk.DestDefaults.ALL,
                [Gtk.TargetEntry.new("text/uri-list", 0, 0)],
                Gdk.DragAction.COPY,
            )
            page.connect("drag-data-received", self._on_library_drop)
            toolbar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            toolbar.set_margin_start(12)
            toolbar.set_margin_end(12)
            toolbar.set_margin_top(10)
            toolbar.set_margin_bottom(8)

            row1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.lib_path_label = Gtk.Label(
                xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.MIDDLE
            )
            self.lib_path_label.set_text(f"库目录：{self._library_dir}")
            self.lib_path_label.set_tooltip_text(str(self._library_dir))
            self.lib_path_label.get_style_context().add_class("muted")
            row1.pack_start(self.lib_path_label, True, True, 0)
            self.lib_folder_btn = Gtk.Button.new_from_icon_name(
                "folder-open-symbolic", Gtk.IconSize.BUTTON
            )
            self.lib_folder_btn.set_tooltip_text("打开 DEB 库目录")
            self.lib_folder_btn.connect(
                "clicked", lambda *_a: self._open_directory(self._library_dir)
            )
            self.lib_refresh_btn = Gtk.Button.new_from_icon_name(
                "view-refresh-symbolic", Gtk.IconSize.BUTTON
            )
            self.lib_refresh_btn.set_tooltip_text("重新扫描 DEB 库")
            self.lib_refresh_btn.connect(
                "clicked", lambda *_a: self._refresh_library()
            )
            self.lib_import_btn = Gtk.Button(label="导入 DEB…")
            self.lib_import_btn.get_style_context().add_class("suggested-action")
            self.lib_import_btn.connect("clicked", self._on_import_clicked)
            row1.pack_end(self.lib_import_btn, False, False, 0)
            row1.pack_end(self.lib_refresh_btn, False, False, 0)
            row1.pack_end(self.lib_folder_btn, False, False, 0)
            toolbar.pack_start(row1, False, False, 0)

            row2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            self.lib_search = Gtk.SearchEntry()
            self.lib_search.set_placeholder_text("搜索 DEB 库中的包名、版本或状态…")
            self.lib_search.set_hexpand(True)
            self.lib_search.connect("search-changed", self._on_lib_search_changed)
            self.lib_count_label = Gtk.Label(label="")
            self.lib_count_label.get_style_context().add_class("muted")
            row2.pack_start(self.lib_search, True, True, 0)
            row2.pack_end(self.lib_count_label, False, False, 0)
            toolbar.pack_start(row2, False, False, 0)
            page.pack_start(toolbar, False, False, 0)

            self.lib_store = Gtk.ListStore(
                str, str, str, str, str, int, str, str, str
            )
            self.lib_filter = self.lib_store.filter_new()
            self.lib_filter.set_visible_func(self._lib_visible_func)
            self.lib_sort = Gtk.TreeModelSort.new_with_model(self.lib_filter)
            self.lib_sort.set_sort_column_id(LIB_COL_NAME, Gtk.SortType.ASCENDING)
            self.lib_view = Gtk.TreeView(model=self.lib_sort)
            self.lib_view.set_headers_visible(True)
            self.lib_view.set_enable_search(False)
            self.lib_view.set_tooltip_column(LIB_COL_TOOLTIP)
            selection = self.lib_view.get_selection()
            selection.set_mode(Gtk.SelectionMode.SINGLE)
            selection.connect("changed", self._on_lib_selection_changed)

            self._append_text_column(
                self.lib_view, "软件包", LIB_COL_NAME, width=214, ellipsize=True
            )
            self._append_text_column(
                self.lib_view, "版本", LIB_COL_VERSION, width=160, ellipsize=True
            )
            self._append_text_column(
                self.lib_view, "架构", LIB_COL_ARCH, width=76, ellipsize=True
            )
            self._append_text_column(
                self.lib_view,
                "大小",
                LIB_COL_SIZE_TEXT,
                width=84,
                sort_col=LIB_COL_SIZE_KB,
                xalign=1.0,
            )
            status_renderer = Gtk.CellRendererText()
            status_col = Gtk.TreeViewColumn("状态", status_renderer)
            status_col.set_cell_data_func(status_renderer, self._lib_status_cell_data)
            status_col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            status_col.set_fixed_width(210)
            status_col.set_resizable(True)
            status_col.set_sort_column_id(LIB_COL_STATUS_KEY)
            self.lib_view.append_column(status_col)

            self.lib_list_stack = Gtk.Stack()
            self.lib_list_stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            loading = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=10,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            loading_spinner = Gtk.Spinner()
            loading_spinner.start()
            loading_text = Gtk.Label(label="正在扫描 DEB 库…")
            loading_text.get_style_context().add_class("muted")
            loading.pack_start(loading_spinner, False, False, 0)
            loading.pack_start(loading_text, False, False, 0)
            self.lib_list_stack.add_named(loading, "loading")

            empty = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=8,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            empty_icon = Gtk.Image.new_from_icon_name(
                "package-x-generic", Gtk.IconSize.DIALOG
            )
            self.lib_empty_title = Gtk.Label(label="DEB 库还是空的")
            self.lib_empty_title.get_style_context().add_class("empty-title")
            self.lib_empty_sub = Gtk.Label(
                label="点击“导入 DEB…”把用户下载的 .deb 收进独立库，和系统包分开管理。"
            )
            self.lib_empty_sub.set_line_wrap(True)
            self.lib_empty_sub.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
            self.lib_empty_sub.set_max_width_chars(48)
            self.lib_empty_sub.set_justify(Gtk.Justification.CENTER)
            self.lib_empty_sub.get_style_context().add_class("empty-sub")
            self.lib_empty_button = Gtk.Button(label="导入 DEB…")
            self.lib_empty_button.get_style_context().add_class("suggested-action")
            self.lib_empty_button.connect("clicked", self._on_import_clicked)
            empty.pack_start(empty_icon, False, False, 0)
            empty.pack_start(self.lib_empty_title, False, False, 0)
            empty.pack_start(self.lib_empty_sub, False, False, 0)
            empty.pack_start(self.lib_empty_button, False, False, 6)
            self.lib_list_stack.add_named(empty, "empty")

            table_page = Gtk.ScrolledWindow()
            table_page.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            table_page.set_shadow_type(Gtk.ShadowType.NONE)
            table_page.add(self.lib_view)
            self.lib_list_stack.add_named(table_page, "table")
            self.lib_list_stack.set_visible_child_name("loading")

            self.lib_detail_stack = self._build_lib_detail()
            paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
            paned.set_wide_handle(True)
            paned.pack1(self.lib_list_stack, True, True)
            paned.pack2(self.lib_detail_stack, False, False)
            paned.set_position(400)
            page.pack_start(paned, True, True, 0)
            return page

        def _build_lib_detail(self):
            stack = Gtk.Stack()
            stack.set_size_request(-1, 280)
            empty = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=8,
                halign=Gtk.Align.CENTER,
                valign=Gtk.Align.CENTER,
            )
            icon = _brand_image(96)
            title = Gtk.Label(label="选择一个 DEB 文件查看详情")
            title.get_style_context().add_class("empty-title")
            subtitle = Gtk.Label(label="库中的 DEB 独立于系统软件包，导入后不会自动安装。")
            subtitle.get_style_context().add_class("empty-sub")
            empty.pack_start(icon, False, False, 0)
            empty.pack_start(title, False, False, 0)
            empty.pack_start(subtitle, False, False, 0)
            stack.add_named(empty, "empty")

            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            content.set_margin_start(14)
            content.set_margin_end(14)
            content.set_margin_top(10)
            content.set_margin_bottom(10)
            header = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.lib_title = Gtk.Label(
                xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END
            )
            self.lib_title.get_style_context().add_class("detail-title")
            self.lib_badge = Gtk.Label()
            self.lib_badge.get_style_context().add_class("badge")
            self.lib_badge.set_valign(Gtk.Align.CENTER)
            title_row.pack_start(self.lib_title, True, True, 0)
            title_row.pack_end(self.lib_badge, False, False, 0)
            self.lib_sub = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
            self.lib_sub.get_style_context().add_class("detail-sub")
            header.pack_start(title_row, False, False, 0)
            header.pack_start(self.lib_sub, False, False, 0)
            content.pack_start(header, False, False, 0)

            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            self.lib_btn_install = Gtk.Button(label="安装…")
            self.lib_btn_install.get_style_context().add_class("suggested-action")
            self.lib_btn_contents = Gtk.Button(label="查看内容")
            self.lib_btn_folder = Gtk.Button(label="打开所在目录")
            self.lib_btn_delete = Gtk.Button(label="移入回收站")
            self.lib_btn_delete.get_style_context().add_class("destructive-action")
            self.lib_btn_install.connect("clicked", self._on_lib_install)
            self.lib_btn_contents.connect("clicked", self._on_lib_contents)
            self.lib_btn_folder.connect("clicked", self._on_lib_folder)
            self.lib_btn_delete.connect("clicked", self._on_lib_delete)
            for button in (
                self.lib_btn_install,
                self.lib_btn_contents,
                self.lib_btn_folder,
                self.lib_btn_delete,
            ):
                actions.pack_start(button, False, False, 0)
            content.pack_start(actions, False, False, 0)
            content.pack_start(
                Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL),
                False,
                False,
                2,
            )

            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_shadow_type(Gtk.ShadowType.NONE)
            scrolled.set_vexpand(True)
            grid = Gtk.Grid(column_spacing=16, row_spacing=5)
            grid.set_margin_start(2)
            grid.set_margin_end(2)
            grid.set_margin_top(4)
            grid.set_margin_bottom(4)
            fields = [
                ("status", "状态"),
                ("path", "文件路径"),
                ("package", "包名"),
                ("version", "版本"),
                ("arch", "架构"),
                ("size", "大小"),
                ("priority", "优先级"),
                ("section", "分区"),
                ("maintainer", "维护者"),
                ("homepage", "主页"),
                ("depends", "依赖"),
                ("recommends", "推荐"),
                ("description", "描述"),
            ]
            for index, (key, caption) in enumerate(fields):
                caption_label = Gtk.Label(label=caption, xalign=0, yalign=0)
                caption_label.get_style_context().add_class("detail-caption")
                caption_label.set_size_request(66, -1)
                value_label = Gtk.Label(xalign=0, yalign=0)
                value_label.set_line_wrap(True)
                value_label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
                value_label.set_selectable(True)
                value_label.set_hexpand(True)
                value_label.set_max_width_chars(80)
                value_label.get_style_context().add_class("detail-value")
                grid.attach(caption_label, 0, index, 1, 1)
                grid.attach(value_label, 1, index, 1, 1)
                self._lib_field_labels[key] = value_label
            scrolled.add(grid)
            content.pack_start(scrolled, True, True, 0)
            stack.add_named(content, "content")
            stack.set_visible_child_name("empty")
            return stack

        def _lib_status_cell_data(self, column, cell, model, treeiter, data=None):
            status_key = model.get_value(treeiter, LIB_COL_STATUS_KEY)
            colors = {
                "new": self._palette["unknown_color"],
                "same": self._palette["user_color"],
                "upgrade": self._palette["system_color"],
                "downgrade": self._palette["auto_color"],
                "other-arch": self._palette["auto_color"],
                "error": self._palette["residual_color"],
                "unknown": self._palette["unknown_color"],
            }
            cell.set_property("text", model.get_value(treeiter, LIB_COL_STATUS_LABEL))
            cell.set_property(
                "foreground", colors.get(status_key, self._palette["unknown_color"])
            )

        def _lib_visible_func(self, model, treeiter, data=None):
            query = self._lib_search_text
            if not query:
                return True
            for col in (
                LIB_COL_NAME,
                LIB_COL_VERSION,
                LIB_COL_ARCH,
                LIB_COL_STATUS_LABEL,
            ):
                value = model.get_value(treeiter, col)
                if value and query in value.casefold():
                    return True
            return False

        def _lib_matches(self, deb: DebFile) -> bool:
            query = self._lib_search_text
            if not query:
                return True
            _state_key, state_label = self._lib_state.get(
                deb.path, ("unknown", "—")
            )
            for value in (
                deb.package or deb.filename,
                deb.version,
                deb.arch,
                state_label,
            ):
                if value and query in value.casefold():
                    return True
            return False

        def _on_lib_search_changed(self, entry) -> None:
            self._lib_search_text = entry.get_text().strip().casefold()
            if hasattr(self, "lib_filter"):
                self.lib_filter.refilter()
                if self._selected_lib_path:
                    deb = self._library_by_path.get(self._selected_lib_path)
                    if deb is None or not self._lib_matches(deb):
                        self.lib_view.get_selection().unselect_all()
                self._update_lib_list_state()

        def _on_lib_selection_changed(self, selection) -> None:
            model, treeiter = selection.get_selected()
            if treeiter is None:
                self._show_lib_detail(None)
            else:
                self._show_lib_detail(model.get_value(treeiter, LIB_COL_PATH))

        def _select_lib_path(self, path: str) -> bool:
            treeiter = self.lib_sort.get_iter_first()
            while treeiter is not None:
                if self.lib_sort.get_value(treeiter, LIB_COL_PATH) == path:
                    tree_path = self.lib_sort.get_path(treeiter)
                    self.lib_view.get_selection().select_path(tree_path)
                    self.lib_view.scroll_to_cell(tree_path, None, False, 0.0, 0.0)
                    return True
                treeiter = self.lib_sort.iter_next(treeiter)
            return False

        def _current_deb(self) -> Optional[DebFile]:
            if not self._selected_lib_path:
                return None
            return self._library_by_path.get(self._selected_lib_path)

        def _refresh_library(self, select_path: Optional[str] = None) -> None:
            if self._closing:
                return
            if self._lib_loading:
                self._lib_refresh_pending = True
                if select_path is not None:
                    self._pending_lib_select = select_path
                return
            if select_path is None:
                select_path = self._selected_lib_path
            self._pending_lib_select = select_path
            self._lib_loading = True
            self._update_busy_ui()
            if hasattr(self, "lib_list_stack"):
                self.lib_list_stack.set_visible_child_name("loading")
            thread = threading.Thread(
                target=self._load_library_worker, args=(select_path,), daemon=True
            )
            thread.start()

        def _load_library_worker(self, select_path: Optional[str]) -> None:
            try:
                ensure_library_dir(self._library_dir)
                files = scan_library(self._library_dir)
                error = None
            except Exception as exc:
                logging.exception("扫描 DEB 库失败")
                files, error = [], str(exc)
            GLib.idle_add(self._on_library_loaded, files, error, select_path)

        def _compute_lib_states(self) -> dict[str, tuple[str, str]]:
            states: dict[str, tuple[str, str]] = {}
            for deb in self._library_files:
                if not deb.valid:
                    states[deb.path] = ("error", "无法读取")
                elif not self._packages_ready:
                    states[deb.path] = ("unknown", "状态未知（软件包数据未就绪）")
                else:
                    states[deb.path] = deb_state(deb, self._packages)
            return states

        def _on_library_loaded(self, files, error, select_path) -> bool:
            if self._closing:
                return False
            self._lib_loading = False
            want_path = select_path if select_path is not None else self._selected_lib_path
            self._lib_error = error
            self._library_files = files or []
            self._library_by_path = {deb.path: deb for deb in self._library_files}
            self._lib_state = self._compute_lib_states()
            self.lib_store.clear()
            for deb in self._library_files:
                state_key, state_label = self._lib_state.get(
                    deb.path, ("unknown", "—")
                )
                tooltip = deb.path + (("\n" + deb.error) if deb.error else "")
                self.lib_store.append(
                    [
                        deb.path,
                        deb.package or deb.filename,
                        deb.version or "—",
                        deb.arch or "—",
                        human_size(deb.size),
                        deb.size,
                        state_label,
                        state_key,
                        tooltip,
                    ]
                )
            self._update_lib_list_state()
            self._update_busy_ui()
            selected = False
            if want_path and want_path in self._library_by_path:
                deb = self._library_by_path[want_path]
                if self._lib_matches(deb):
                    selected = self._select_lib_path(want_path)
            if not selected:
                self._show_lib_detail(None)
            self._update_lib_count()
            if self._lib_refresh_pending:
                self._lib_refresh_pending = False
                pending_select = self._pending_lib_select
                self._refresh_library(select_path=pending_select)
            return False

        def _update_lib_count(self) -> None:
            count = self.lib_sort.iter_n_children(None)
            total = len(self._library_files)
            self.lib_count_label.set_text(f"显示 {count} / 共 {total} 个 DEB")

        def _update_lib_list_state(self) -> None:
            if not hasattr(self, "lib_list_stack"):
                return
            self._update_lib_count()
            count = self.lib_sort.iter_n_children(None)
            if self._lib_loading:
                self.lib_list_stack.set_visible_child_name("loading")
                return
            if self._lib_error:
                self.lib_empty_title.set_text("无法使用 DEB 库")
                self.lib_empty_sub.set_text(self._lib_error)
                self.lib_empty_button.set_sensitive(False)
                self.lib_list_stack.set_visible_child_name("empty")
                return
            self.lib_empty_button.set_sensitive(True)
            if len(self._library_files) == 0:
                self.lib_empty_title.set_text("DEB 库还是空的")
                self.lib_empty_sub.set_text(
                    "点击“导入 DEB…”或把 .deb 拖到这里，收进独立库，和系统包分开管理。"
                )
                self.lib_list_stack.set_visible_child_name("empty")
            elif count == 0:
                self.lib_empty_title.set_text(
                    f"没有匹配 “{self._lib_search_text[:24]}” 的 DEB"
                )
                self.lib_empty_sub.set_text("换一个关键词或清空搜索。")
                self.lib_list_stack.set_visible_child_name("empty")
            else:
                self.lib_list_stack.set_visible_child_name("table")

        def _refresh_library_states(self) -> None:
            if not hasattr(self, "lib_store"):
                return
            self._lib_state = self._compute_lib_states()
            treeiter = self.lib_store.get_iter_first()
            while treeiter is not None:
                path = self.lib_store.get_value(treeiter, LIB_COL_PATH)
                state_key, state_label = self._lib_state.get(
                    path, ("unknown", "—")
                )
                self.lib_store.set_value(treeiter, LIB_COL_STATUS_LABEL, state_label)
                self.lib_store.set_value(treeiter, LIB_COL_STATUS_KEY, state_key)
                treeiter = self.lib_store.iter_next(treeiter)
            self.lib_filter.refilter()
            if self._selected_lib_path:
                deb = self._library_by_path.get(self._selected_lib_path)
                if deb is None or not self._lib_matches(deb):
                    self.lib_view.get_selection().unselect_all()
            self._update_lib_list_state()
            if self._selected_lib_path:
                self._show_lib_detail(self._selected_lib_path)

        def _show_lib_detail(self, path: Optional[str]) -> None:
            deb = self._library_by_path.get(path) if path else None
            if deb is None:
                self._selected_lib_path = None
                self.lib_detail_stack.set_visible_child_name("empty")
                self._set_lib_buttons(None)
                return
            self._selected_lib_path = deb.path
            state_key, state_label = self._lib_state.get(deb.path, ("unknown", "—"))
            self.lib_title.set_text(deb.package or deb.filename)
            if deb.valid:
                self.lib_sub.set_text(f"{deb.version} · {deb.arch} · {deb.filename}")
            else:
                self.lib_sub.set_text(deb.filename)
            self._set_badge(self.lib_badge, state_key, state_label)
            fields = deb.fields
            labels = self._lib_field_labels
            status_text = state_label
            if deb.error:
                status_text = f"{state_label}（{deb.error}）"
            labels["status"].set_text(status_text)
            labels["path"].set_text(deb.path)
            labels["package"].set_text(deb.package or "—")
            labels["version"].set_text(deb.version or "—")
            labels["arch"].set_text(deb.arch or "—")
            labels["size"].set_text(human_size(deb.size))
            labels["priority"].set_text(fields.get("Priority") or "—")
            labels["section"].set_text(fields.get("Section") or "—")
            labels["maintainer"].set_text(fields.get("Maintainer") or "—")
            labels["homepage"].set_text(fields.get("Homepage") or "—")
            labels["depends"].set_text(fields.get("Depends") or "—")
            labels["recommends"].set_text(fields.get("Recommends") or "—")
            if fields.get("Description"):
                description = fields["Description"]
            elif deb.error:
                description = "无法读取该 DEB 的 control 信息：" + deb.error
            else:
                description = "（无描述）"
            labels["description"].set_text(description)
            self._set_lib_buttons(deb)
            self.lib_detail_stack.set_visible_child_name("content")

        def _set_lib_buttons(self, deb: Optional[DebFile]) -> None:
            if deb is None or not deb.valid:
                self.lib_btn_install.set_sensitive(False)
                self.lib_btn_install.set_label("安装…")
                self.lib_btn_contents.set_sensitive(False)
                self.lib_btn_folder.set_sensitive(deb is not None)
                self.lib_btn_delete.set_sensitive(deb is not None)
                return
            state_key, _state_label = self._lib_state.get(
                deb.path, ("unknown", "—")
            )
            action_label = LIB_ACTION_LABELS.get(state_key)
            self.lib_btn_install.set_sensitive(action_label is not None)
            self.lib_btn_install.set_label(action_label or "安装…")
            self.lib_btn_contents.set_sensitive(True)
            self.lib_btn_folder.set_sensitive(True)
            self.lib_btn_delete.set_sensitive(True)

        def _installed_match_for_deb(self, deb: DebFile) -> Optional[PackageRecord]:
            same = [
                p
                for p in self._packages
                if p.is_installed and p.name == deb.package and p.arch == deb.arch
            ]
            if same:
                return same[0]
            any_arch = [
                p
                for p in self._packages
                if p.is_installed and p.name == deb.package
            ]
            return any_arch[0] if any_arch else None

        def _on_import_clicked(self, *args) -> None:
            if self._operation_running:
                return
            chooser = Gtk.FileChooserDialog(
                title="导入 DEB 文件",
                transient_for=self,
                action=Gtk.FileChooserAction.OPEN,
            )
            chooser.add_buttons(
                "取消",
                Gtk.ResponseType.CANCEL,
                "导入",
                Gtk.ResponseType.ACCEPT,
            )
            chooser.set_select_multiple(True)
            deb_filter = Gtk.FileFilter()
            deb_filter.set_name("Debian 软件包 (*.deb)")
            deb_filter.add_pattern("*.deb")
            deb_filter.add_pattern("*.DEB")
            chooser.add_filter(deb_filter)
            all_filter = Gtk.FileFilter()
            all_filter.set_name("所有文件")
            all_filter.add_pattern("*")
            chooser.add_filter(all_filter)
            downloads = Path.home() / "Downloads"
            if downloads.is_dir():
                chooser.set_current_folder(str(downloads))
            response = chooser.run()
            paths = chooser.get_filenames() if response == Gtk.ResponseType.ACCEPT else []
            chooser.destroy()
            if paths:
                self._import_paths(paths, announce=True)

        def _on_library_drop(self, widget, context, x, y, data, info, timestamp) -> None:
            if self._operation_running:
                context.finish(False, False, timestamp)
                return
            paths: list[str] = []
            for uri in data.get_uris() or []:
                if not uri.startswith("file://"):
                    continue
                try:
                    path = Path(Gio.File.new_for_uri(uri).get_path())
                except Exception:
                    continue
                if path.is_file() and path.suffix.lower() == ".deb":
                    paths.append(str(path))
            if not paths:
                context.finish(False, False, timestamp)
                return
            context.finish(True, False, timestamp)
            self._import_paths(paths, announce=True)

        def _import_startup_paths(self) -> bool:
            if self._startup_paths:
                paths = [p for p in self._startup_paths if os.path.isfile(p)]
                self._startup_paths = []
                if paths:
                    self._import_paths(paths, announce=True)
            return False

        def _import_paths(self, paths, announce: bool = True) -> None:
            try:
                ensure_library_dir(self._library_dir)
            except DebManagerError as exc:
                self._show_error("无法使用 DEB 库", str(exc))
                self._refresh_library()
                return
            copied = 0
            skipped = 0
            errors: list[str] = []
            last_dest: Optional[str] = None
            for path in paths:
                def on_conflict(dest):
                    return self._confirm(
                        "文件已存在",
                        f"库中已有同名文件：{dest.name}",
                        "是否用新文件替换库中的版本？",
                        ok_label="替换",
                        destructive=True,
                    )

                try:
                    dest, status = import_deb_to_library(
                        path, self._library_dir, on_conflict
                    )
                except DebManagerError as exc:
                    errors.append(f"{Path(path).name}：{exc}")
                    continue
                except OSError as exc:
                    errors.append(f"{Path(path).name}：复制失败：{exc}")
                    continue
                if status == "copied":
                    copied += 1
                    if dest is not None:
                        last_dest = str(dest)
                else:
                    skipped += 1
                    if dest is not None:
                        last_dest = str(dest)
            if errors:
                message = (
                    f"已导入 {copied} 个，跳过 {skipped} 个，失败 {len(errors)} 个。\n\n"
                    + "\n".join(errors)
                )
                self._show_error("导入 DEB 部分失败", message)
            elif announce and copied == 0 and skipped > 0:
                self._show_info(
                    "未导入新文件", "所选文件已存在于库中，或已跳过同名文件。"
                )
            self._refresh_library(select_path=last_dest)

        def _on_lib_install(self, *args) -> None:
            deb = self._current_deb()
            if not deb or not deb.valid or self._operation_running:
                return
            state_key, _state_label = self._lib_state.get(
                deb.path, ("unknown", "—")
            )
            mode = LIB_BACKEND_MODES.get(state_key)
            if not mode:
                self._show_error("无法安装", "无法判断该 DEB 的安装状态，已取消。")
                return
            install_args = [deb.path, mode]
            try:
                command = build_privileged_command("install-local", install_args)
            except (PrivilegedRequestError, DebManagerError) as exc:
                self._show_error("无法安装", str(exc))
                return
            installed = self._installed_match_for_deb(deb)
            extra: list[str] = []
            if state_key in ("new", "other-arch"):
                primary = f"安装 {deb.package} {deb.version}？"
                ok_label = "安装"
                extra.append("依赖由 APT 解析，可能需要从软件源下载依赖。")
            elif state_key == "same":
                primary = f"重新安装 {deb.package} {deb.version}？"
                ok_label = "重新安装"
                extra.append("将使用库中的本地 DEB 重新安装当前版本。")
            elif state_key == "upgrade":
                old = installed.version if installed else "?"
                primary = f"升级 {deb.package}：{old} → {deb.version}？"
                ok_label = "升级"
                extra.append("将用库中的本地 DEB 替换已安装版本。")
            else:  # downgrade
                old = installed.version if installed else "?"
                primary = f"将 {deb.package} 降级到 {deb.version}？"
                ok_label = "降级安装"
                extra.append(f"当前已安装较新的 {old}。降级可能导致依赖不满足。")
            if installed and installed.group == "system":
                extra.append(
                    "注意：该包当前归类为系统原生包，本地安装会替换其版本。"
                )
            extra.append("需要管理员授权。")
            secondary = (
                "将执行："
                + shorten_middle(shlex.join(command), 220)
                + "\n"
                + "\n".join(extra)
            )
            if not self._confirm(
                "安装本地 DEB",
                primary,
                secondary,
                ok_label=ok_label,
                destructive=(state_key == "downgrade"),
            ):
                return
            self._start_operation(
                "安装本地 DEB",
                f"正在处理 {deb.package} {deb.version}…",
                "install-local",
                install_args,
                keep_open=True,
                on_success=self._refresh_all,
            )

        def _on_lib_contents(self, *args) -> None:
            deb = self._current_deb()
            if not deb or not deb.valid or self._bg_tasks > 0:
                return
            path, filename = deb.path, deb.filename

            def work():
                try:
                    return deb_contents(path)
                except DebManagerError as exc:
                    return f"无法读取内容：{exc}"

            self._run_background(
                work,
                done=lambda out: self._show_text_dialog(
                    f"内容 · {filename}", out, mono=True
                ),
                label=f"读取 {filename} 内容",
            )

        def _on_lib_folder(self, *args) -> None:
            deb = self._current_deb()
            if deb is not None:
                self._open_directory(Path(deb.path).parent)

        def _on_lib_delete(self, *args) -> None:
            deb = self._current_deb()
            if deb is None or self._operation_running:
                return
            if not self._confirm(
                "移除库文件",
                f"将 {deb.filename} 移入回收站？",
                "只会移除库中的 .deb 文件，不会卸载已经安装的软件。",
                ok_label="移入回收站",
                destructive=True,
            ):
                return
            try:
                remove_library_file(deb.path, self._library_dir)
            except DebManagerError as exc:
                self._show_error("无法移除库文件", str(exc))
                return
            self._selected_lib_path = None
            self._show_lib_detail(None)
            self._refresh_library()

        def _open_directory(self, path: Path) -> None:
            try:
                Gio.AppInfo.launch_default_for_uri(
                    Path(path).expanduser().absolute().as_uri(), None
                )
            except Exception as exc:
                self._show_error("无法打开目录", str(exc))

        # ---------- 通用对话框与提权执行 ----------

        def _on_refresh_clicked(self, *args) -> None:
            if self._operation_running:
                return
            self._refresh_all()
            self._refresh_library()

        def _confirm(
            self,
            title: str,
            primary: str,
            secondary: str,
            ok_label: str = "执行",
            destructive: bool = False,
        ) -> bool:
            dialog = Gtk.MessageDialog(
                transient_for=self,
                modal=True,
                message_type=Gtk.MessageType.QUESTION,
                buttons=Gtk.ButtonsType.NONE,
            )
            dialog.set_title(title)
            dialog.set_property("text", primary)
            dialog.set_property("secondary-text", secondary)
            dialog.add_button("取消", Gtk.ResponseType.CANCEL)
            ok_button = dialog.add_button(ok_label, Gtk.ResponseType.OK)
            if destructive:
                ok_button.get_style_context().add_class("destructive-action")
            dialog.set_default_response(Gtk.ResponseType.CANCEL)
            try:
                response = dialog.run()
            finally:
                dialog.destroy()
            return response == Gtk.ResponseType.OK

        def _show_error(self, title: str, message: str) -> None:
            dialog = Gtk.MessageDialog(
                transient_for=self,
                modal=True,
                message_type=Gtk.MessageType.ERROR,
                buttons=Gtk.ButtonsType.CLOSE,
            )
            dialog.set_title(title)
            dialog.set_property("text", title)
            dialog.set_property("secondary-text", message)
            dialog.run()
            dialog.destroy()

        def _show_info(self, title: str, message: str) -> None:
            dialog = Gtk.MessageDialog(
                transient_for=self,
                modal=True,
                message_type=Gtk.MessageType.INFO,
                buttons=Gtk.ButtonsType.CLOSE,
            )
            dialog.set_title(title)
            dialog.set_property("text", title)
            dialog.set_property("secondary-text", message)
            dialog.run()
            dialog.destroy()

        def _show_text_dialog(
            self,
            title: str,
            text: str,
            wrap: bool = False,
            mono: bool = True,
            width: int = 780,
            height: int = 540,
        ) -> None:
            dialog = Gtk.Dialog(title=title, transient_for=self, modal=True)
            dialog.set_default_size(width, height)
            dialog.add_button("关闭", Gtk.ResponseType.CLOSE)
            area = dialog.get_content_area()
            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_shadow_type(Gtk.ShadowType.IN)
            scrolled.set_vexpand(True)
            textview = Gtk.TextView()
            textview.set_editable(False)
            textview.set_cursor_visible(False)
            textview.set_monospace(mono)
            if wrap:
                textview.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            else:
                textview.set_wrap_mode(Gtk.WrapMode.NONE)
            textview.set_left_margin(10)
            textview.set_right_margin(10)
            textview.set_top_margin(10)
            textview.set_bottom_margin(10)
            textview.get_buffer().set_text(text)
            scrolled.add(textview)
            area.pack_start(scrolled, True, True, 0)
            dialog.show_all()
            dialog.run()
            dialog.destroy()

        def _show_about(self, *args) -> None:
            dialog = Gtk.AboutDialog(transient_for=self, modal=True)
            dialog.set_program_name(APP_NAME)
            dialog.set_version(APP_VERSION)
            logo = _brand_pixbuf(128)
            if logo is not None:
                dialog.set_logo(logo)
            else:
                dialog.set_logo_icon_name("system-software-install")
            dialog.set_comments(
                "按来源分类并管理 Debian 软件包，支持本地 DEB 库。"
            )
            dialog.set_copyright("Copyright © 2026 Debscope contributors")
            dialog.set_authors(["Debscope contributors"])
            dialog.run()
            dialog.destroy()

        def _start_operation(
            self,
            title: str,
            headline: str,
            op: str,
            args: list[str],
            keep_open: bool = True,
            on_success=None,
        ) -> None:
            if self._operation_running:
                return
            try:
                command = build_privileged_command(op, args)
                argv = privileged_argv(op, args)
            except (PrivilegedRequestError, DebManagerError) as exc:
                self._show_error("无法执行", str(exc))
                return
            dialog = OperationDialog(self, title, shlex.join(command))
            dialog.headline.set_text(headline)
            dialog.show_all()
            self._operation_running = True
            self._update_busy_ui()

            def reader() -> None:
                rc = 1
                try:
                    proc = subprocess.Popen(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        bufsize=1,
                    )
                    assert proc.stdout is not None
                    for line in proc.stdout:
                        GLib.idle_add(dialog.append, line)
                    rc = proc.wait()
                except FileNotFoundError as exc:
                    GLib.idle_add(dialog.append, f"无法启动授权/后端程序：{exc}\n")
                    rc = 127
                except Exception as exc:
                    logging.exception("执行系统操作失败")
                    GLib.idle_add(dialog.append, f"执行失败：{exc}\n")
                    rc = 1
                GLib.idle_add(self._on_operation_done, dialog, rc, keep_open, on_success)

            threading.Thread(target=reader, daemon=True).start()

        def _safe_destroy_dialog(self, dialog) -> bool:
            try:
                dialog.destroy()
            except Exception:
                pass
            return False

        def _on_operation_done(self, dialog, rc, keep_open, on_success) -> bool:
            if self._closing:
                return False
            dialog.finish(rc)
            self._operation_running = False
            self._update_busy_ui()
            if rc == 0:
                if on_success is not None:
                    try:
                        on_success()
                    except Exception:
                        logging.exception("操作完成后的刷新失败")
                if not keep_open:
                    GLib.timeout_add(500, self._safe_destroy_dialog, dialog)
            return False

    def main(argv=None) -> int:
        logging.basicConfig(
            level=logging.WARNING,
            format="%(asctime)s %(levelname)s %(message)s",
            stream=sys.stderr,
        )
        try:
            GLib.set_prgname("debscope")
            GLib.set_application_name(APP_NAME)
        except Exception:
            pass
        if _register_brand_icon():
            try:
                Gtk.Window.set_default_icon_name("debscope")
            except Exception:
                pass
        args = list(sys.argv[1:] if argv is None else argv)
        startup: list[str] = []
        for arg in args:
            if arg.startswith("-"):
                continue
            try:
                path = Path(arg).expanduser().absolute()
                if path.is_file() and path.suffix.lower() == ".deb":
                    startup.append(str(path))
            except OSError:
                pass
        app = Gtk.Application(application_id="io.github.debscope.Debscope")
        state: dict[str, Optional[DebManagerWindow]] = {"window": None}

        def on_window_destroy(*_args):
            state["window"] = None
            app.quit()

        def on_activate(application):
            window = state.get("window")
            if window is None:
                window = DebManagerWindow(startup)
                application.add_window(window)
                state["window"] = window
                window.connect("destroy", on_window_destroy)
                window.show_all()
                window._update_pkg_action_bar()
                if startup:
                    GLib.idle_add(window._import_startup_paths)
            else:
                window.deiconify()
                window.present()

        app.connect("activate", on_activate)
        return app.run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
