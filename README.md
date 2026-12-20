# Debscope

![Debscope](assets/banner.png)

一个轻量的 Debian 软件包管理器：查看已安装的 `.deb` 来自哪里，并单独管理本地 `.deb` 库。

## 安装

仓库不提交构建产物，先生成安装包：

```bash
python3 packaging/build_deb.py
sudo apt install ./dist/debscope_1.0.2_all.deb
```

从应用菜单打开 **Debscope**，或直接运行 `debscope`。卸载：`sudo apt remove debscope`。

不安装也可以直接运行：

```bash
python3 debscope.py
```

依赖：`python3-gi`、`gir1.2-gtk-3.0`、`dpkg`、`dpkg-deb`、`apt`、`apt-mark`、`pkexec`、`gio`（Mint / Ubuntu 桌面默认自带）。

## 功能

- 已安装软件包（dpkg）：按 **系统原生 / 用户安装 / 用户依赖 / 配置残留 / 未确定** 分类，支持搜索、详情和被依赖查看。
- 搜索在当前左侧视图内过滤；在“全部已安装”下搜索时会同时命中名称匹配的配置残留包。
- 操作：卸载、彻底卸载、手动/自动标记、锁定版本、文件清单、清理孤立依赖、一键清理全部配置残留。
- 彻底卸载成功后只读扫描用户级残留（如 `~/.local/share/<应用>`），列出依据、置信度和大小；勾选后用户文件走 `gio trash`（可恢复），`/etc` 下的 `*.dpkg-old/new/dist` 单独列出并经 `pkexec` 清理；相关进程只警告不杀。
- 用户 DEB 库：`~/.local/share/debscope/debs`，支持导入（也可把 `.deb` 直接拖到库页面）、查看状态、安装/升级/降级、移入回收站。
- 界面：窗口、空详情页和应用菜单使用同一套 Debscope 图标。

### 分类规则

- **系统原生**：在 `/var/log/installer/initial-status.gz`（或 `initial-status`）的安装器初始清单中。
- **用户安装**：不在初始清单，且 `apt-mark showmanual` 为手动标记。
- **用户依赖**：不在初始清单，且为自动标记（通常被其他包拉入）。
- **配置残留**：dpkg 状态为 `config-files`（`rc`）。
- **未确定**：缺少初始清单或标记，无法判定。

已安装列表里的条目都来自 dpkg；APT 只是下载 `.deb`、解析依赖并调用 dpkg 的前端。本地 DEB 库是独立目录，**导入不等于安装**。分类是来源判断，不是安全评级；初始清单缺失时只做带置信度的推断。

## 安全

- 读取分类不需要 root。
- 卸载、标记、锁定、清理孤立依赖和安装本地 DEB 都先显示命令并确认，再通过 `pkexec` 调用系统 `apt-get` / `apt-mark`。
- 彻底卸载前额外显示 `apt-get -s` 预览；残留清理只允许白名单用户目录内的路径，拒绝白名单根目录本身和经符号链接逃逸的路径。
- 后端不经过 shell，校验包名和本地 `.deb` 路径。
- 默认不联网；只有安装本地 DEB 且缺依赖时，由 APT 访问已配置的软件源。

## 项目结构

```text
Debscope/
├── debscope.py              # 主程序：数据层 + 提权后端 + GTK 界面
├── packaging/
│   └── build_deb.py         # .deb 构建脚本
├── assets/
│   ├── icon.png             # 应用图标
│   ├── banner.png           # README 横幅
│   └── icons/hicolor/…      # 16–512 多尺寸图标
├── pyproject.toml           # 项目元数据 + GUI 入口
├── LICENSE                  # MIT
├── .gitignore
└── README.md
```

## 从源码构建

需要 `dpkg-deb`、`du` 和 Python 3.11+（构建脚本读取 `pyproject.toml`）：

```bash
python3 packaging/build_deb.py
sudo apt install ./dist/debscope_1.0.2_all.deb
```

构建产物包含 `/usr/bin/debscope`、`/usr/lib/debscope/debscope.py`、应用菜单入口、图标和文档。

`pyproject.toml` 同时提供 `debscope = "debscope:main"` 入口，便于后续通过 setuptools 分发；GTK 等系统依赖仍需由发行版包管理器安装。

## 许可证

MIT，见 [LICENSE](LICENSE)。图标与横幅由 AI 生成图片裁剪制作。
