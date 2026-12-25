# Debscope

![Debscope](assets/banner.png)

轻量 Debian 软件包管理器，GTK 3 + Python。查看已安装包的来源，管理本地 `.deb` 库，清理卸载后的用户级残留。

## 安装

依赖 `python3-gi`、`gir1.2-gtk-3.0`、`dpkg`、`dpkg-deb`、`apt`、`apt-mark`、`pkexec`、`gio`，Mint / Ubuntu 桌面一般自带。

```bash
python3 packaging/build_deb.py
sudo apt install ./dist/debscope_1.0.2_all.deb
```

也可以直接运行源码。

```bash
python3 debscope.py
```

卸载用 `sudo apt remove debscope`。

## 功能

- 已安装包按 **系统原生 / 用户安装 / 用户依赖 / 配置残留 / 未确定** 分类，支持搜索、详情和被依赖查看。
- 支持卸载、彻底卸载、手动/自动标记、锁定版本、文件清单、清理孤立依赖、一键清理全部配置残留。
- 彻底卸载前显示 `apt-get -s` 预览。成功后只读扫描用户级残留，勾选确认后用户目录文件走 `gio trash`，`/etc` 下 `*.dpkg-old/new/dist` 单独经 `pkexec` 清理，运行中的相关进程只警告不杀。
- 用户 DEB 库默认在 `~/.local/share/debscope/debs`，支持拖放导入、查看状态、安装/升级/降级和移入回收站。

## 分类规则

- **系统原生**：在 `/var/log/installer/initial-status.gz` 或 `initial-status` 的初始清单中。
- **用户安装**：不在初始清单，且 `apt-mark showmanual` 为手动标记。
- **用户依赖**：不在初始清单，且为自动标记。
- **配置残留**：dpkg 状态为 `config-files`（`rc`）。
- **未确定**：缺少初始清单或标记。

已安装列表全部来自 dpkg，APT 只是下载 `.deb`、解析依赖并调用 dpkg 的前端。本地 DEB 库是独立目录，导入不等于安装。分类表示来源判断，不代表安全评级。

## 安全

- 读取和分类不需要 root。
- 卸载、标记、锁定、清理依赖和安装本地 DEB 都先显示命令并确认，再通过 `pkexec` 调用系统 `apt-get` / `apt-mark`。
- 残留清理只允许白名单用户目录内的路径，拒绝白名单根目录本身和经符号链接逃逸的路径。
- 后端不经过 shell，校验包名和本地 `.deb` 路径。
- 默认不联网，只有安装本地 DEB 且缺依赖时由 APT 访问已配置的源。

## 项目结构

```text
Debscope/
├── debscope.py              # 数据层、提权后端和 GTK 界面
├── packaging/
│   └── build_deb.py         # .deb 构建脚本
├── assets/
│   ├── icon.png             # 512px 应用图标
│   ├── banner.png           # README 横幅
│   ├── logo-source.jpg      # 图标原图
│   └── icons/hicolor/…      # 16–512 多尺寸图标
├── pyproject.toml
├── README.md
├── LICENSE
└── .gitignore
```

`pyproject.toml` 读取 `README.md` 作为项目说明，构建脚本依赖 `dpkg-deb`、`du` 和 Python 3.11+。

## 许可证

MIT，见 [LICENSE](LICENSE)。
