# 跨端多设备 OpenWrt LuCI 免密安全壳客户端设计规范（v1.0 定稿）

- **文档版本**：v1.0（个人自用极简定稿，已吸收前两轮评审的实用建议并裁剪过度防御）
- **日期**：2026-12-11
- **目标平台**：macOS（首发）→ Android / OPPO Pad Mini（第二阶段）→ 按需扩展 iOS / Windows / Linux
- **技术框架**：`egoist/mygo`（使用官方上游版本，**不 Fork、不魔改框架宿主源码**）
- **基准设备**：ZTE U30 Air (64GB)，OpenWrt 25.12.6 / Linux 6.18.67 LTS，`uhttpd` `:443` TLSv1.3，LuCI `Aurora` 主题

---

## 1. 产品定位与核心目标

做一个**个人自用、打开即用、防陌生网络钓鱼**的 OpenWrt 随身 WiFi 管理壳：

1. **免输网址与密码**：持久化保存多台路由器配置，冷启动自动直达默认主力设备面板；路由器 1 小时会话过期或重启后自动无感重登。
2. **有序多 IP 自动容灾**：每台设备维护一个有序 IPv4 列表（如 `192.168.78.1` → `100.64.0.10` → `10.10.0.10`），启动时并发探活并按优先级选最优可达入口。
3. **密码学抗钓鱼（SPKI 公钥固定）**：每条配置包含第 4 个字段——路由器 `:443` 证书的 **SPKI 公钥 SHA-256 指纹**；所有连接强制校验公钥指纹，在陌生 Wi-Fi 撞上同名网关（如假 `192.168.78.1`）时自动识别跳过，绝不交出密码。
4. **零路由器改动、兼容日常 LuCI 插件**：路由器端保持原样（直接复用现成 `:443` HTTPS），客户端用系统 WebView 原样渲染 LuCI（含 `Aurora` 主题、`luci-app-mu300`、`luci-app-battery-curve`、`luci-app-tailscale-community` 等）。
5. **保持极简与可维护**：安全模型面向「个人可信终端 + 个人可信路由器 + 不可信外部网络」，不做脱离自用场景的企业级过度设计。

### 1.1 明确裁剪项（v1 不做）
- 不支持明文 HTTP `:80` 降级与未绑定公钥的自动登录。
- 不做自定义原生登录/2FA 表单（自动登录失败直接报错回退到原生设置页修改密码即可；若路由器启用了交互式二次验证，再由用户按需处理）。
- 不在反代层解析或拦截 LuCI 的 UCI `confirm`（改网络 90 秒回滚期间，App 只需暂停自动换路即可）。
- 不为 Android 端同 IP 双机缓存隔离去 Fork `egoist/mygo` 魔改 `MULTI_PROFILE` 宿主代码。
- 不支持 `ttyd` 网页终端（终端直接用原生 SSH）；不做复杂的移动端自定义备份下载劫持（macOS 走原生下载，移动端备份走常规方式）。
- v1 仅支持显式 IPv4 多入口，域名解析与双栈竞速留待有需要时再加。

---

## 2. 基准设备与 `egoist/mygo` 实证约束

以下事实均已于 2026-12-11 通过实机与源码（`egoist/mygo@28f2302`）核验确认：

- **U30 Air 路由器侧（零改动就绪）**：
  - `uhttpd` 已在 `:443` 监听 TLSv1.3（`TLS_AES_256_GCM_SHA384`），同时承载 `/`、`/cgi-bin/luci/` 与 `/ubus`；
  - `https://192.168.78.1`、`https://100.64.0.10`（Tailscale）、`https://10.10.0.10`（EasyTier）三条通道均已实测通过 `uhttpd` 的 `rfc1918_filter`；
  - 现有 ECDSA P-256 证书 `/etc/uhttpd.crt` 的 SPKI SHA-256 指纹为 `9YzaWtik5z352SjD20NjATWM8L/1gGI2pquVAfx/K1I=`（复用 `/etc/uhttpd.key` 续签时指纹不变）；
  - `/etc/config/luci` 中 `sessiontime='3600'`（内存存储，1 小时或重启即清），未登录访问 `/cgi-bin/luci/` 返回 `HTTP 403` + `x-luci-login-required: yes`。
- **`egoist/mygo` 框架侧（决定为何选 B1 与单窗口）**：
  - 移动端未实现 `SetCertificateErrorHandler` 与 `mygo.Cookies` → **WebView 无法直连自签 `:443`，因此全端统一用 Go 本地回环反代完成 TLS Pinning 与 Cookie 管理**；
  - `ui.WebView(v)` 嵌入单 `SurfaceWindow` 全五端原生支持（含顶部原生浮层胶囊），且可避开 Android `Window.Push` 下 `Navigation.back()` 抢先弹出整个 WebView 的问题；
  - `mygo.Secrets` 全五端原生支持系统钥匙串（macOS Keychain / Android Keystore AES-GCM / iOS Keychain / Windows CredMgr / Linux libsecret）；
  - Android `mygo.json` 原生支持 `"cleartextLocalhost": true`（仅放行 `127.0.0.1` 明文）；
  - 桌面端零 CGO，移动端打包由 `mygo build -platform android|ios` 自动处理少量胶水 CGO。

---

## 3. 总体架构（单轨 Go 本地回环反代）

```text
+-----------------------------------------------------------------------+
| 单主窗口 SurfaceWindow (MyGo Native UI)                                |
|  - Layer 1: 设备列表页 / 新增与编辑设备配置页（4 核心字段）             |
|  - Layer 2: 顶部极细切换胶囊 [设备名 · 当前IP ▾] + 内嵌 ui.WebView      |
+----------------------------------+------------------------------------+
                                   | http://127.0.0.1:<随机端口>/
                                   | 校验 Host + 本代次 Cookie + 禁访异端口回环
                                   v
+-----------------------------------------------------------------------+
| internal/core (纯 Go，与 UI 解耦)                                      |
|  - 并发鉴真探活器 (150 ms 有序优先级窗口)                              |
|  - 本地回环反代 (127.0.0.1:0, 仅服务当前激活的 1 台设备)                |
|  - 串行自动代登 & Go 内存 CookieJar (持有上游 sysauth_https)            |
+----------------------------------+------------------------------------+
                                   | 统一验真 http.Transport
                                   | TLS + VerifyConnection 强校验 SPKI
                                   | Proxy=nil, 禁 TLS 恢复, 禁跨源跳与 HTTP
                                   v
                      https://<verified-ipv4>:443 (OpenWrt uhttpd)
```

### 3.1 上游连接与公钥固定（核心安全防线）
所有探活、自动登录、业务反代共用同一个验真连接工厂：
1. **强制 SPKI Pinning**：`tls.Config` 设置 `MinVersion: tls.VersionTLS12`、`InsecureSkipVerify: true`（仅用于接管自定义校验）、`SessionTicketsDisabled: true`（关闭会话恢复），在 **`VerifyConnection`** 中计算叶证书 `cs.PeerCertificates[0].RawSubjectPublicKeyInfo` 的 SHA-256，并与配置中的 `spki_sha256` 做常量时间比对（`subtle.ConstantTimeCompare`）。
2. **证书过期友好处理**：不因证书 `NotAfter` 过期而硬锁死用户——只要 SPKI 公钥匹配，过期时在顶部状态条温和提示「路由器证书已过期，建议续签」，依然允许进入后台操作。
3. **固定上游与禁降级**：`http.Transport` 固定 `Proxy: nil`（不走系统/环境变量代理），硬编码仅允许 `https://` 目标；关闭写请求与登录请求的自动跟跳，绝不将上游 Cookie 或密码随跨源重定向发往其他主机。
4. **连接与会话绑定**：上游 `http.Transport` 与内存 `CookieJar` 绑定到当前激活的 `(deviceID, sessionGen)`；切换或退出设备时立即关闭旧监听、取消在途 `context.Context` 并 `CloseIdleConnections()`。

### 3.2 本地回环反代边界（简洁且顺手防低级风险）
1. **监听与门禁**：
   - 仅绑定 `127.0.0.1:0`（随机空闲端口）；
   - 校验请求 `Host == "127.0.0.1:<当前端口>"` 以及当前代次随机生成的本地 `HttpOnly; SameSite=Strict` Cookie（macOS 启动前用 `mygo.Cookies.Set` 写入；Android 首跳走一次性 5 秒 `/__bootstrap?n=<token>` 兑换后 `303` 跳至干净路径 `/`）；
   - 写操作（非 `GET`/`HEAD`）校验 `Origin == "http://127.0.0.1:<当前端口>"`，不返回任何 CORS 头。
2. **堵死异端口回环、放行正常外网资源（针对评审 P0-1 的务实平衡）**：
   - 在 WebView 导航拦截（`WillNavigate`）及响应 CSP / 规则中，**禁止 WebView 访问除当前端口外的其他 `127.0.0.1` / `localhost` / `[::1]` 端口**（几行代码同时堵住本机跨端口 Cookie 泄漏和 `ttyd :7681` 误连）；
   - **不封杀常规外网只读 `https://` 子资源**（保证 `luci-app-tailscale-community` 拉取 DERP 地区表等正常功能不受损）。
3. **沙箱与外链**：
   - LuCI WebView 设置 `PageOptions.Untrusted = true`（屏蔽 Go 绑定），不挂载自定义特权协议；
   - 拦截 `window.open` / 外链（如 Tailscale 登录授权 `https://login.tailscale.com/...`）：外部 `https://` 交由系统默认浏览器打开；拒绝的弹窗在 Android 端明确返回 `handled=true` 防止宿主继续触发 `ACTION_VIEW`。
4. **上游头与 Cookie 处理**：
   - 上游 `Set-Cookie: sysauth*` 由 Go 内存 `CookieJar` 接管，不下发给 WebView；发往上游前清除浏览器侧回环 Cookie 并由 Go `CookieJar` 重建；
   - 发往上游的 `Host`、`Origin`、`Referer` 统一改写为当前已验真上游 `https://<ip>:<port>`，同源 `Location` 重定向改写回当前回环地址。

---

## 4. 数据模型与持久化

### 4.1 配置文件（`devices.json`，应用私有目录 `0600`）
元数据存本地 JSON，密码通过 `mygo.Secrets` 存入系统钥匙串（macOS Keychain / Android Keystore 等）；若运行环境无系统钥匙串，明确提示仅支持本次内存运行不落盘。

```json
{
  "schema_version": 1,
  "default_device_id": "u30-air-64g",
  "last_device_id": "u30-air-64g",
  "devices": [
    {
      "id": "u30-air-64g",
      "name": "ZTE U30 Air (64GB)",
      "endpoints": [
        "https://192.168.78.1:443",
        "https://100.64.0.10:443",
        "https://10.10.0.10:443"
      ],
      "username": "root",
      "password_ref": "luci-shell:u30-air-64g",
      "spki_sha256": "9YzaWtik5z352SjD20NjATWM8L/1gGI2pquVAfx/K1I=",
      "updated_at": "2026-12-11T22:55:00+08:00"
    }
  ]
}
```

### 4.2 配置校验与公钥绑定体验
- **4 个核心字段**：名称 + **有序 IPv4 列表（默认 1 个框 +「+ 备用地址」按钮，自动补全 `https://` 与 `:443`）** + 用户名 + 密码 + **服务器公钥指纹（`spki_sha256`）**。
- **公钥获取与核对**：配置页提供复制路由器端一键查看公钥指纹的命令（`openssl x509 -in /etc/uhttpd.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64`）；也提供「读取当前网络主机指纹」辅助填入按钮，但提示用户**务必在可信连接（如 USB 或 SSH 核对后）保存**；同一 `spki_sha256` 不允许重复绑定两台不同设备。
- **默认启动设备**：优先打开 `default_device_id`，未设置则打开 `last_device_id`，均无则停留在设备列表页。

---

## 5. 并发鉴真探活与有序选路

1. **并发启动**：同时向 `endpoints[0..N-1]` 发起带 2 秒超时的探活（复用统一验真连接工厂）：
   - 先通过 TLS + SPKI 指纹比对；
   - 再发轻量 `GET /cgi-bin/luci/`（限读响应头与前 4 KiB），确认返回 `403`（含 `x-luci-login-required: yes`）或 `200` LuCI 页面，才记为 `READY`；普通异常 `403`/`502` 或 `SPKI_MISMATCH` 均不判就绪。
2. **有序优先级选路（150 ms 单调宽限窗口）**：
   - 在单一协调协程内顺序处理结果，避免竞态；
   - 若最高优先级 `endpoints[0]` 命中 `READY`，立即选用并取消其余探测；
   - 若较低优先级 `endpoints[k]` 先命中，记录为当前最佳候选并启动唯一 150 ms 宽限定时器；窗口内若有更高优先级命中则切换为更高优先级，或所有更高优先级均已失败时提前提交；到点提交当前最佳候选并取消其余探测；
   - 遇到 `SPKI_MISMATCH`（例如陌生 Wi-Fi 假冒 `192.168.78.1`）自动静默跳过并记录日志，无缝命中列表中下一个真实入口（如 `100.64.0.10`）；
   - 全部入口均不可达时，停留在原生设备列表页，逐入口展示简洁原因（不可达 / 超时 / 公钥不匹配）。
3. **黏性与重连**：选中后保持当前入口黏性；仅在前台恢复、系统切网或连续传输失败（且当前未处于 LuCI 90 秒配置应用倒计时期间）时触发去抖重探。

---

## 6. 双层交互与极简自动登录流

### 6.1 双层导航（单 `SurfaceWindow` 内嵌 `ui.WebView`）
- **Layer 1（MyGo Native 设备列表与配置页）**：卡片式展示已保存的随身 WiFi / 路由器，支持点击直进、新增、编辑 4 字段、设为默认、删除。
- **Layer 2（LuCI 面板页）**：
  - 顶部极细状态胶囊（约 28–32 pt）：显示 **`🔒 设备名 · 当前命中 IP ▾`**，点击即可**一步直回设备列表/配置页**（或执行刷新、退出当前会话）；桌面端配快捷键 `Cmd/Ctrl+Shift+L` 切设备、`Cmd/Ctrl+R` 刷新。
  - **返回键行为**：在 Layer 2 按返回键（Android 侧滑/物理返回）时，由 Go `BackPressed` 处理——若 `webView.Page().CanGoBack()` 为真则页内后退；若已退到 WebView 最外层，则关闭当前会话并返回 Layer 1 原生设备列表页。
- **单活跃设备与切换清理**：v1 同一时刻只激活 1 台设备；切设备时递增 `sessionGen++`，关闭旧反代与旧 WebView、销毁旧连接池与 `CookieJar`，丢弃旧代次的迟到异步回调。macOS 为每台设备使用 `mygo` 原生独立 `Session`；Android 直接用上游 `mygo`（依赖独立回环端口 + Go `CookieJar` 隔离会话）。

### 6.2 极简自动登录与报错回退（按用户拍板）
1. 首次进入或上游返回 `403`（`x-luci-login-required: yes`）时，Go 侧按设备加互斥锁**串行**执行 1 次登录 `POST /cgi-bin/luci/`（带 `luci_username` + 从 `mygo.Secrets` 读取的密码，超时 8 秒，不跟跨源跳转）。
2. 用新 `CookieJar` 发一次 `GET /cgi-bin/luci/admin/status/overview` 确认已进入后台（返回 `200` 且无 `x-luci-login-required: yes`）：
   - **成功**：继续放行页面；若触发 403 的原请求是只读 `GET`/`HEAD` 则自动重放，若原请求是 `POST`/`PUT`/`DELETE` 写操作则**不自动重放**，提示用户「会话已恢复，请确认刚才的操作后重新提交」。
   - **失败（密码不对 / 超时 / 开启了二次验证等）**：**立刻停止自动重试（绝不死循环，也不切其他 IP 继续试）**，关闭当前 WebView 直接退回 **Layer 1 原生 UI**，清晰弹窗/红条提示「登录失败：用户名或密码错误（或路由器开启了额外验证），请在设置中核对后重试」，旁边直接提供「修改配置」按钮。

---

## 7. 分阶段实现与简洁验收清单

### 7.1 实施里程碑
- **M1 · macOS 可用版**：完成 `internal/core`（SPKI 校验、并发有序探活、受限 `127.0.0.1:0` 反代、串行自动登录与失败回退、`mygo.Secrets`）+ MyGo Native 设备列表/配置页 + 单窗口 `ui.WebView` 与顶部切换胶囊，在 MacBook 上连 U30 Air 日常可用。
- **M2 · Android 版（OPPO Pad Mini）**：启用 `"cleartextLocalhost": true` 与一次性 `/__bootstrap` 本地会话兑换，验收单窗口返回键「先退页内、到顶回配置页」与外链（Tailscale 授权）跳系统浏览器，打包 APK 装到 OPPO Pad Mini 上线使用。
- **M3 · 按需扩展**：后续如有需要再编译 iOS / Windows / Linux 版本。

### 7.2 必过核心验收用例（精炼 5 条）
1. **三入口自动选路**：U30 Air 填入 `192.168.78.1`、`100.64.0.10`、`10.10.0.10`，分别测试 USB/Wi-Fi、纯 Tailscale、仅 EasyTier 场景，确认均能自动选中最高优可达入口并免密直进 LuCI 首页。
2. **钓鱼拦截实测**：本地起一个自签（或任意非匹配公钥的）假 HTTPS 服务模拟同 IP 冒牌网关，确认探活自动识别 `SPKI_MISMATCH` 跳过且抓包确认假站点收到 **0 次** 密码提交；列表中存在真入口时自动命中真机。
3. **过期与重启自愈**：手动重启 U30 Air 或清空 `/tmp/luci-sessions` 后重新打开/刷新 App，确认自动重新登录进入面板；中断的 `POST` 写操作不被重复提交。
4. **改密失败友好回退**：故意填错密码，确认仅向路由器发 **1 次** 登录请求，立即退回原生界面给出明确「登录失败，密码不对」提示并可直接修改重连。
5. **插件与交互实测**：验证 `Aurora` 主题、`luci-app-mu300`、`luci-app-battery-curve`、`luci-app-tailscale-community`（含 DERP 地区表正常显示与外链跳系统浏览器）、回环异端口访问被拦截、以及顶部胶囊与返回键切回设备列表顺畅无卡顿。
