<p align="center">
  <img src="resources/icon.png" alt="LuCI Shell Logo" width="128" height="128" />
</p>

# LuCI Shell

个人自用、跨端多设备的 **OpenWrt LuCI 免密安全壳客户端**（基于 [`egoist/mygo`](https://github.com/egoist/mygo) 原生窗口 + Go 本地回环反代）。

- **免输网址与密码**：多台路由器/随身 WiFi 持久化管理，冷启动自动直达默认主力设备，会话过期或路由器重启后自动无感重登。
- **有序多 IP 并发探活**：每台设备配置有序 IPv4 列表（如 USB/Wi-Fi → Tailscale → EasyTier），并发探活配合 150 ms 优先级宽限窗口自动选出最优可达入口。
- **SPKI 公钥固定防钓鱼**：强制校验路由器 `:443` 叶证书的 `SPKI SHA-256` 指纹，在陌生 Wi-Fi 撞上同名假网关时静默跳过，绝不交出密码。
- **零路由器改动**：直接复用 OpenWrt 现成 `uhttpd` `:443` HTTPS，完整保留原生 LuCI 页面与各类插件（`Aurora` 主题、`luci-app-mu300`、`luci-app-battery-curve`、`luci-app-tailscale-community` 等）。

## 文档与设计稿

- **设计规范（v1.0 定稿）**：[`docs/design-spec-v1.0.md`](docs/design-spec-v1.0.md)
- **在线 Doop 设计画布**：https://doop.design/c/-R-XXA7E6x
- **Doop 源码与关联配置**：[`designs/`](designs/) · [`.doop/config.json`](.doop/config.json)

## UI 设计预览

### macOS 桌面端

| 01 · 设备列表 (Layer 1) | 02 · 4 核心字段配置 |
| :---: | :---: |
| ![macOS 设备列表](docs/ui-preview/mac-01-device-list.jpg) | ![macOS 设备配置](docs/ui-preview/mac-02-device-config.jpg) |

| 03 · 并发鉴真探活（钓鱼拦截） | 04 · 自动登录失败回退态 |
| :---: | :---: |
| ![并发鉴真探活](docs/ui-preview/mac-03-probe-phishing.jpg) | ![登录失败回退](docs/ui-preview/mac-04-login-fallback.jpg) |

| 05 · LuCI 面板与顶部切换胶囊 (Layer 2) |
| :---: |
| ![macOS Layer 2 面板](docs/ui-preview/mac-05-luci-shell.jpg) |

### Android 平板（OPPO Pad Mini）

| 01 · 设备列表（竖屏） | 02 · 4 字段配置（竖屏） |
| :---: | :---: |
| ![Android 设备列表](docs/ui-preview/and-01-device-list.jpg) | ![Android 设备配置](docs/ui-preview/and-02-device-config.jpg) |

| 03 · Layer 2 LuCI 面板与证书过期提示（横屏） |
| :---: |
| ![Android 横屏 LuCI 面板](docs/ui-preview/and-03-luci-shell-landscape.jpg) |

## 快速开始

### 本地运行与构建（macOS）

要求 Go 1.27+（零 CGO）：

```sh
# 跑核心安全与选路测试（含并发竞态检测）
go test -race -v ./...

# 直接运行 macOS 原生应用
go run ./cmd/luci-shell

# 编译独立二进制
go build -o ./bin/luci-shell ./cmd/luci-shell
```

### Android 与 iOS 打包

项目根目录已内置 [`mygo.json`](mygo.json)（Android 已配置 `"cleartextLocalhost": true`，iOS 已配置 `"distribution": "unsigned"` 与 `NSAllowsLocalNetworking`），可使用 `egoist/mygo` CLI 直接构建：

```sh
# Android APK (arm64)
go run github.com/egoist/mygo/cmd/mygo@latest build -platform android/arm64

# iOS 未签名 IPA（需 macOS + Xcode，供 LiveContainer / SideStore 侧载重签）
go run github.com/egoist/mygo/cmd/mygo@latest build -platform ios
```

### LiveContainer / SideStore 订阅源

推送 `v*` 标签或手动发布 GitHub Release 后，可通过聚合源在 iPhone 上直接安装与覆盖更新：

- **Source JSON**：`https://ch1y1z1.github.io/livecontainer-source/apps.json`
- **一键添加至 LiveContainer**：`livecontainer://source?url=https://ch1y1z1.github.io/livecontainer-source/apps.json`

## 目录结构

```text
.
├── docs/
│   ├── design-spec-v1.0.md     # v1.0 系统设计规范
│   └── ui-preview/             # Doop 渲染预览图
├── designs/                    # Doop 画布同步 HTML 源稿
├── .doop/config.json           # Doop 画布绑定配置（不含密钥）
├── internal/core/              # 纯 Go 核心引擎（SPKI 校验 / 并发探活 / 回环反代 / 自动代登）
├── internal/ui/                # MyGo Native UI（Layer 1 设备管理 + Layer 2 顶栏胶囊与 WebView）
└── cmd/luci-shell/             # 应用入口
```
