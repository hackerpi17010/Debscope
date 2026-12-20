#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建 Debscope 的 Debian 安装包（不依赖 debhelper / fakeroot）。"""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError as exc:  # Python < 3.11
    raise SystemExit("构建脚本需要 Python 3.11+（tomllib）") from exc

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "debscope"
ARCH = "all"
MAINTAINER = "Debscope contributors <noreply@example.com>"
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256, 512)


def run(command: list[str]) -> None:
    print("+", " ".join(command))
    subprocess.run(command, check=True)


def main() -> int:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = meta["version"]

    # 构建前只做语法检查，不执行程序
    source_name = "debscope.py"
    source = (ROOT / source_name).read_text(encoding="utf-8")
    compile(source, source_name, "exec")

    for extra in ("assets/icon.png", "README.md", "LICENSE", "debscope.py"):
        if not (ROOT / extra).is_file():
            raise SystemExit(f"缺少文件：{extra}")
    for size in ICON_SIZES:
        icon = (
            ROOT
            / "assets"
            / "icons"
            / "hicolor"
            / f"{size}x{size}"
            / "apps"
            / "debscope.png"
        )
        if not icon.is_file():
            raise SystemExit(f"缺少图标：{icon}")

    work = Path(tempfile.mkdtemp(prefix="debscope-build-"))
    try:
        stage = work / f"{PACKAGE}_{version}_{ARCH}"

        def install_file(src: Path, rel: str, mode: int = 0o644) -> None:
            dest = stage / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            os.chmod(dest, mode)

        # 程序主体与品牌图标
        install_file(ROOT / "debscope.py", "usr/lib/debscope/debscope.py")
        install_file(ROOT / "assets/icon.png", "usr/lib/debscope/assets/icon.png")
        wrapper = stage / "usr/bin/debscope"
        wrapper.parent.mkdir(parents=True, exist_ok=True)
        wrapper.write_text(
            "#!/usr/bin/python3\n"
            "# -*- coding: utf-8 -*-\n"
            "import sys\n"
            "sys.path.insert(0, \"/usr/lib/debscope\")\n"
            "from debscope import main\n"
            "\n"
            "if __name__ == \"__main__\":\n"
            "    sys.exit(main())\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, 0o755)

        # 图标主题
        for size in ICON_SIZES:
            src = (
                ROOT
                / "assets"
                / "icons"
                / "hicolor"
                / f"{size}x{size}"
                / "apps"
                / "debscope.png"
            )
            install_file(
                src, f"usr/share/icons/hicolor/{size}x{size}/apps/debscope.png"
            )

        # 桌面入口
        desktop = stage / "usr/share/applications/debscope.desktop"
        desktop.parent.mkdir(parents=True, exist_ok=True)
        desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Debscope\n"
            "Comment=查看并管理 Debian 软件包\n"
            "Exec=/usr/bin/debscope %F\n"
            "Icon=debscope\n"
            "Terminal=false\n"
            "Categories=System;PackageManager;\n"
            "MimeType=application/vnd.debian.binary-package;\n"
            "Keywords=deb;dpkg;apt;package;\n"
            "StartupWMClass=debscope\n"
            "StartupNotify=true\n",
            encoding="utf-8",
        )
        os.chmod(desktop, 0o644)

        # 文档
        doc_dir = stage / "usr/share/doc/debscope"
        install_file(ROOT / "README.md", "usr/share/doc/debscope/README.md")
        install_file(ROOT / "LICENSE", "usr/share/doc/debscope/LICENSE")

        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8").strip()
        indented = "\n".join(
            (" " + line) if line else " ." for line in license_text.splitlines()
        )
        copyright_text = (
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
            "Upstream-Name: debscope\n"
            "Upstream-Contact: Debscope contributors <noreply@example.com>\n"
            "\n"
            "Files: *\n"
            "Copyright: 2026 Debscope contributors\n"
            "License: MIT\n"
            f"{indented}\n"
        )
        (doc_dir / "copyright").write_text(copyright_text, encoding="utf-8")
        os.chmod(doc_dir / "copyright", 0o644)

        changelog = (
            f"{PACKAGE} ({version}) unstable; urgency=medium\n"
            "\n"
            "  * Initial release.\n"
            "\n"
            f" -- {MAINTAINER}  Sat, 20 Dec 2026 00:00:00 +0800\n"
        ).encode("utf-8")
        with gzip.open(doc_dir / "changelog.gz", "wb") as gz:
            gz.write(changelog)
        os.chmod(doc_dir / "changelog.gz", 0o644)

        # DEBIAN/control
        size_kb = int(
            subprocess.check_output(["du", "-sk", str(stage / "usr")]).split()[0]
        )
        control = (
            f"Package: {PACKAGE}\n"
            f"Version: {version}\n"
            "Section: admin\n"
            "Priority: optional\n"
            f"Architecture: {ARCH}\n"
            "Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-3.0, "
            "pkexec | policykit-1, libglib2.0-bin\n"
            "Recommends: apt\n"
            f"Installed-Size: {size_kb}\n"
            f"Maintainer: {MAINTAINER}\n"
            "Description: Debian package manager with source classification\n"
            " 按来源分类并管理 Debian 软件包，支持本地 DEB 库。\n"
        )
        debian_dir = stage / "DEBIAN"
        debian_dir.mkdir(parents=True, exist_ok=True)
        (debian_dir / "control").write_text(control, encoding="utf-8")
        os.chmod(debian_dir / "control", 0o644)

        # 统一目录权限，避免系统目录出现组可写
        os.chmod(stage, 0o755)
        for directory in stage.rglob("*"):
            if directory.is_dir():
                os.chmod(directory, 0o755)

        dist = ROOT / "dist"
        dist.mkdir(exist_ok=True)
        output = dist / f"{PACKAGE}_{version}_{ARCH}.deb"
        run(
            [
                "dpkg-deb",
                "--root-owner-group",
                "--build",
                str(stage),
                str(output),
            ]
        )
        print(f"已生成：{output}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
