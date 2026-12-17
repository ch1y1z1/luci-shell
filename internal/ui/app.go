package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ch1y1z1/luci-shell/internal/core"
	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type screenKind int

const (
	screenList screenKind = iota
	screenEdit
	screenProbing
	screenLuCI
)

type failKind int

const (
	failKindNone failKind = iota
	failKindProbe
	failKindAuth
)

type alertState struct {
	DeviceID string
	Tone     badgeTone
	Title    string
	Body     string
}

type endpointDraft struct {
	Key   int
	Value *ui.Signal[string]
}

// App owns the single SurfaceWindow, reactive UI state, and active LuCI session.
type App struct {
	store *core.ConfigStore
	win   *mygo.Window

	// UI context captured on first view build for thread-safe c.Post updates.
	ctxMu sync.Mutex
	uiCtx *ui.Context

	screen      *ui.Signal[screenKind]
	devices     *ui.Signal[[]core.Device]
	defaultID   *ui.Signal[string]
	alert       *ui.Signal[*alertState]
	lastHitMap  *ui.Signal[map[string]string]
	lastRTTMap  *ui.Signal[map[string]int64]
	failedDevID *ui.Signal[string]
	failedKind  *ui.Signal[failKind]

	// Edit form state
	editIsNew     *ui.Signal[bool]
	editDeviceID  *ui.Signal[string]
	editName      *ui.Signal[string]
	editMakeDef   *ui.Signal[bool]
	editEndpoints *ui.Signal[[]endpointDraft]
	editUsername  *ui.Signal[string]
	editPassword  *ui.Signal[string]
	editPassMask  *ui.Signal[bool]
	editPassDirty *ui.Signal[bool]
	editHasPass   *ui.Signal[bool]
	editSPKI      *ui.Signal[string]
	editError     *ui.Signal[string]
	editFetching  *ui.Signal[bool]
	nextDraftKey  int

	// Probing state
	probeDevice   *ui.Signal[core.Device]
	probeResults  *ui.Signal[[]core.EndpointProbeResult]
	probeStageMsg *ui.Signal[string]
	probeCancel   context.CancelFunc

	// Active Layer 2 session state (single active device, Spec §6.1)
	sessionGen     atomic.Uint64
	activeProxy    *core.SessionProxy
	activeWebView  *ui.Signal[*mygo.WebView]
	activeDevice   *ui.Signal[core.Device]
	activeEndpoint *ui.Signal[string]
	certExpired    *ui.Signal[bool]
	certDismissed  *ui.Signal[bool]
	certNotAfter   *ui.Signal[string]
	navTick        *ui.Signal[int]

	// Foreground / network-change hot-swap coordination
	startedAt     time.Time
	reprobeMu     sync.Mutex
	reprobing     bool
	lastResignAt  time.Time
	lastReprobeAt time.Time
}

// NewApp constructs the LuCI Shell UI controller around store.
func NewApp(store *core.ConfigStore) *App {
	snap := store.Snapshot()
	return &App{
		store:          store,
		screen:         ui.NewSignal(screenList),
		devices:        ui.NewSignalFunc(snap.Devices, nil),
		defaultID:      ui.NewSignal(snap.DefaultDeviceID),
		alert:          ui.NewSignalFunc[*alertState](nil, nil),
		lastHitMap:     ui.NewSignalFunc(map[string]string{}, nil),
		lastRTTMap:     ui.NewSignalFunc(map[string]int64{}, nil),
		failedDevID:    ui.NewSignal(""),
		failedKind:     ui.NewSignal(failKindNone),
		editIsNew:      ui.NewSignal(true),
		editDeviceID:   ui.NewSignal(""),
		editName:       ui.NewSignal(""),
		editMakeDef:    ui.NewSignal(false),
		editEndpoints:  ui.NewSignalFunc[[]endpointDraft](nil, nil),
		editUsername:   ui.NewSignal("root"),
		editPassword:   ui.NewSignal(""),
		editPassMask:   ui.NewSignal(true),
		editPassDirty:  ui.NewSignal(false),
		editHasPass:    ui.NewSignal(false),
		editSPKI:       ui.NewSignal(""),
		editError:      ui.NewSignal(""),
		editFetching:   ui.NewSignal(false),
		probeDevice:    ui.NewSignalFunc(core.Device{}, nil),
		probeResults:   ui.NewSignalFunc[[]core.EndpointProbeResult](nil, nil),
		probeStageMsg:  ui.NewSignal(""),
		activeWebView:  ui.NewSignalFunc[*mygo.WebView](nil, nil),
		activeDevice:   ui.NewSignalFunc(core.Device{}, nil),
		activeEndpoint: ui.NewSignal(""),
		certExpired:    ui.NewSignal(false),
		certDismissed:  ui.NewSignal(false),
		certNotAfter:   ui.NewSignal(""),
		navTick:        ui.NewSignal(0),
		startedAt:      time.Now(),
	}
}

// Run starts the MyGo application with a single SurfaceWindow (Spec §3 & §6.1).
func (a *App) Run() error {
	mygo.App.OnDidResignActive(func() {
		a.reprobeMu.Lock()
		a.lastResignAt = time.Now()
		a.reprobeMu.Unlock()
	})
	mygo.App.OnDidBecomeActive(func() {
		a.onAppResumed()
	})
	mygo.Network.OnChanged(func(st mygo.NetworkStatus) {
		if st.Online {
			a.onNetworkOnline()
		}
	})

	mygo.App.WhenReady(func() {
		a.win = mygo.NewWindow(mygo.WindowOptions{
			Title:     "LuCI Shell",
			Width:     1200,
			Height:    780,
			MinWidth:  420,
			MinHeight: 560,
			Content:   ui.View(a.rootView),
		})
		a.win.OnClose(func(*mygo.CloseEvent) {
			a.teardownSession()
		})

		// Cold startup auto-connect to default/last device (Spec §4.2).
		if dev, ok := a.store.ResolveStartupDevice(); ok {
			go func() {
				// Let the initial frame attach uiCtx before dispatching updates.
				time.Sleep(120 * time.Millisecond)
				a.postUI(func() {
					a.connectDevice(dev)
				})
			}()
		}
	})
	return mygo.App.Run()
}

func (a *App) postUI(fn func()) {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c != nil {
		c.Post(fn)
	}
}

func (a *App) toast(msg string) {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c != nil {
		c.Toast(msg)
	}
}

func (a *App) reloadStore() {
	snap := a.store.Snapshot()
	a.devices.Set(snap.Devices)
	a.defaultID.Set(snap.DefaultDeviceID)
}

func (a *App) rootView() {
	c := ui.Current()
	a.ctxMu.Lock()
	a.uiCtx = c
	a.ctxMu.Unlock()

	// Keyboard shortcuts & Android Back gesture (Spec §6.1).
	ui.Shortcut(ui.Cmd|ui.Shift, ui.KeyL, func() {
		if a.screen.Peek() == screenLuCI {
			a.teardownSession()
			a.screen.Set(screenList)
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyR, func() {
		if a.screen.Peek() == screenLuCI {
			if v := a.activeWebView.Peek(); v != nil && !v.IsDestroyed() {
				v.Page().Reload()
			}
		}
	})
	ui.Shortcut(0, ui.KeyBack, a.handleBack)

	ui.Column().Style(stFill).Children(func() {
		ui.Show(func() bool { return a.screen.Get() == screenList }, a.viewDeviceList)
		ui.Show(func() bool { return a.screen.Get() == screenEdit }, a.viewDeviceEdit)
		ui.Show(func() bool { return a.screen.Get() == screenProbing }, a.viewProbing)
		ui.Show(func() bool { return a.screen.Get() == screenLuCI }, a.viewLuCI)
	})
}

func (a *App) handleBack() {
	switch a.screen.Peek() {
	case screenLuCI:
		// Spec §6.1: GoBack inside WebView first; at top-level exit to Layer 1 Device List.
		if v := a.activeWebView.Peek(); v != nil && !v.IsDestroyed() {
			if v.Page().CanGoBack() {
				v.Page().GoBack()
				return
			}
		}
		a.teardownSession()
		a.screen.Set(screenList)
	case screenEdit:
		a.screen.Set(screenList)
	case screenProbing:
		a.cancelProbe()
		a.screen.Set(screenList)
	}
}

func (a *App) onAppResumed() {
	// Skip the initial startup activation fired right as the window opens.
	if time.Since(a.startedAt) < 1500*time.Millisecond {
		return
	}
	a.reprobeMu.Lock()
	away := time.Since(a.lastResignAt)
	hadResign := !a.lastResignAt.IsZero()
	a.reprobeMu.Unlock()

	// Ignore brief focus flickers (< 1.5s, e.g. pulling down notification shade slightly).
	if hadResign && away < 1500*time.Millisecond {
		return
	}

	a.postUI(func() {
		switch a.screen.Peek() {
		case screenLuCI:
			a.triggerReprobe("foreground", false)
		case screenList:
			// If the user previously saw "暂不可达", switched Wi-Fi/VPN, and returned,
			// automatically retry connecting to that device once.
			if a.failedKind.Peek() == failKindProbe {
				if id := a.failedDevID.Peek(); id != "" {
					if dev, ok := a.store.GetDevice(id); ok {
						a.connectDevice(dev)
					}
				}
			}
		}
	})
}

func (a *App) onNetworkOnline() {
	if time.Since(a.startedAt) < 1500*time.Millisecond {
		return
	}
	a.postUI(func() {
		switch a.screen.Peek() {
		case screenLuCI:
			a.triggerReprobe("network", true)
		case screenList:
			if a.failedKind.Peek() == failKindProbe {
				if id := a.failedDevID.Peek(); id != "" {
					if dev, ok := a.store.GetDevice(id); ok {
						a.connectDevice(dev)
					}
				}
			}
		}
	})
}

// triggerReprobe silently probes all ordered IPv4 endpoints for the active Layer 2
// device and hot-swaps SessionProxy's upstream in place if a better or newly
// reachable endpoint wins — without reloading or tearing down the WebView.
func (a *App) triggerReprobe(reason string, force bool) {
	if a.screen.Peek() != screenLuCI || a.activeProxy == nil {
		return
	}
	gen := a.sessionGen.Load()
	proxy := a.activeProxy
	dev := a.activeDevice.Peek()
	if dev.ID == "" || len(dev.Endpoints) == 0 {
		return
	}

	a.reprobeMu.Lock()
	if a.reprobing {
		a.reprobeMu.Unlock()
		return
	}
	cooldown := 3 * time.Second
	if reason == "upstream-error" {
		cooldown = 5 * time.Second
	}
	if !force && !a.lastReprobeAt.IsZero() && time.Since(a.lastReprobeAt) < cooldown {
		a.reprobeMu.Unlock()
		return
	}
	a.reprobing = true
	a.lastReprobeAt = time.Now()
	a.reprobeMu.Unlock()

	go func() {
		defer func() {
			a.reprobeMu.Lock()
			a.reprobing = false
			a.reprobeMu.Unlock()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), core.DefaultProbeTimeout+500*time.Millisecond)
		defer cancel()

		summary, err := core.ProbeDevice(ctx, dev, core.ProbeOptions{
			EndpointTimeout: core.DefaultProbeTimeout,
			GraceWindow:     core.DefaultGraceWindow,
		})
		if a.sessionGen.Load() != gen {
			return
		}
		if err != nil || summary == nil || summary.Selected == nil {
			if reason == "upstream-error" || reason == "manual" {
				a.postUI(func() {
					if a.sessionGen.Load() == gen {
						a.toast("当前网络下设备暂不可达，切换可用网络后将自动恢复")
					}
				})
			}
			return
		}

		winner := *summary.Selected
		changed, swErr := proxy.SwitchUpstream(winner.Endpoint)
		if swErr != nil || a.sessionGen.Load() != gen {
			return
		}

		rttMs := max(1, winner.Latency.Milliseconds())
		a.postUI(func() {
			if a.sessionGen.Load() != gen {
				return
			}
			a.recordHit(dev.ID, winner.Endpoint, rttMs)
			if winner.Cert != nil && winner.Cert.Expired {
				a.certExpired.Set(true)
				a.certNotAfter.Set(winner.Cert.NotAfter.Format("2006-01-02"))
			}
			if changed {
				a.activeEndpoint.Set(winner.Host)
				a.toast(fmt.Sprintf("网络已切换，反代自动切至 #%d %s (%d ms)", winner.Index+1, winner.Host, rttMs))
			} else if reason == "manual" {
				a.toast(fmt.Sprintf("当前 #%d %s 已是最优可达入口 (%d ms)", winner.Index+1, winner.Host, rttMs))
			}
		})
	}()
}

func (a *App) cancelProbe() {
	if a.probeCancel != nil {
		a.probeCancel()
		a.probeCancel = nil
	}
}

func (a *App) teardownSession() {
	a.sessionGen.Add(1)
	a.cancelProbe()

	if v := a.activeWebView.Peek(); v != nil {
		a.activeWebView.Set(nil)
		if !v.IsDestroyed() {
			v.Destroy()
		}
	}
	if a.activeProxy != nil {
		_ = a.activeProxy.Close()
		a.activeProxy = nil
	}
	a.activeEndpoint.Set("")
	a.certExpired.Set(false)
	a.certDismissed.Set(false)
	a.certNotAfter.Set("")
}

type deviceCardVM struct {
	Key      string
	Device   core.Device
	IsDef    bool
	FailKind failKind
	LastHit  string
	LastRTT  int64
}

func (a *App) deviceCardVMs() []deviceCardVM {
	devs := a.devices.Get()
	defID := a.defaultID.Get()
	errID := a.failedDevID.Get()
	errKind := a.failedKind.Get()
	hits := a.lastHitMap.Get()
	rtts := a.lastRTTMap.Get()
	out := make([]deviceCardVM, 0, len(devs))
	for _, d := range devs {
		isDef := defID == d.ID
		fk := failKindNone
		if errID == d.ID {
			fk = errKind
		}
		hit := hits[d.ID]
		rtt := rtts[d.ID]
		out = append(out, deviceCardVM{
			Key:      fmt.Sprintf("%s|%s|%t|%d|%s|%d", d.ID, d.UpdatedAt, isDef, fk, hit, rtt),
			Device:   d,
			IsDef:    isDef,
			FailKind: fk,
			LastHit:  hit,
			LastRTT:  rtt,
		})
	}
	return out
}

func (a *App) alertList() []*alertState {
	if al := a.alert.Get(); al != nil {
		return []*alertState{al}
	}
	return nil
}

// ============================================================================
// Layer 1: Device List View
// ============================================================================

func (a *App) viewDeviceList() {
	c := ui.Current()
	size := c.Size()
	isWide := func() bool { return size.Get().Width >= wideBreakpoint }
	isCompact := func() bool { return size.Get().Width < wideBreakpoint }

	// Top bar
	ui.Row().Style(stHeaderBar, s.Dynamic(func() s.Attr {
		if isWide() {
			return stHeaderPadWide
		}
		return stHeaderPadCompact
	})).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
			ui.Box().Style(
				s.Width(26), s.Height(26), s.Radius(7),
				s.Background(colDarkSurface),
				s.Align(s.Center), s.Justify(s.Center),
			).Children(func() {
				ui.Text("L").Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(colDarkInk))
			})
			ui.Text("LuCI Shell").Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(colInk))
			ver := mygo.App.Version()
			if ver == "" {
				ver = "1.1.0"
			}
			ui.Text("v" + ver).Style(s.Font(monoFont), s.FontSize(11.5), s.TextColor(colInkMuted))
		})
		ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
			ui.Show(isWide, func() {
				renderBadge("仅 HTTPS :443 · SPKI 强校验", toneVerified)
			})
			renderButton("+ 添加设备", stBtnPrimary, func() { a.openNewDeviceForm() })
		})
	})

	// Workspace: desktop sidebar (>= 760dp) + scrollable main area
	ui.Row().Style(s.Grow(1), s.Width(s.Fill), s.MinHeight(0)).Children(func() {
		// Left sidebar (hidden on narrow portrait screens, matching Doop Android portrait spec)
		ui.Show(isWide, func() {
			ui.Column().Style(stSidebar).Children(func() {
				ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					ui.Text("工作区").Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(colInkMuted), s.Padding(0, 8, 4, 8))
					ui.Row().Style(
						s.Width(s.Fill), s.Padding(9, 10), s.Radius(8),
						s.Background(colAccentSoft), s.Justify(s.SpaceBetween), s.Align(s.Center),
					).Children(func() {
						ui.Text("全部设备").Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(colAccent))
						ui.Text(func() string { return fmt.Sprintf("%d", len(a.devices.Get())) }).Style(s.Font(monoFont), s.FontSize(12), s.TextColor(colAccent))
					})
					ui.Row().Style(
						s.Width(s.Fill), s.Padding(8, 10), s.Radius(8),
						s.Justify(s.SpaceBetween), s.Align(s.Center),
					).Children(func() {
						ui.Text("启动默认主力").Style(s.FontSize(13), s.FontWeight(s.Medium), s.TextColor(colInkSecondary))
						ui.Text(func() string {
							if a.defaultID.Get() != "" {
								return "1"
							}
							return "0"
						}).Style(s.Font(monoFont), s.FontSize(12), s.TextColor(colInkMuted))
					})
				})

				// Bottom security status card
				ui.Column().Style(
					s.Width(s.Fill), s.Padding(14), s.Radius(12),
					s.Background(colGround), s.BorderWidth(1), s.BorderColor(colBorder), s.Gap(8),
				).Children(func() {
					if a.store.SecretsPersistent() {
						ui.Text("系统钥匙串已就绪").Style(s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(colVerified))
						ui.Text("密码仅存系统钥匙串，通过 127.0.0.1:0 回环代理直连已验真 :443 上游，WebView 无法读取密码。").
							Style(s.FontSize(11.5), s.TextColor(colInkSecondary), s.LineHeight(1.45))
					} else {
						ui.Text("仅本次内存模式").Style(s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(colWarn))
						ui.Text("未检测到系统钥匙串，密码仅保留在本次运行内存中，不写入磁盘。").
							Style(s.FontSize(11.5), s.TextColor(colInkSecondary), s.LineHeight(1.45))
					}
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Padding(8, 0, 0, 0), s.BorderWidth(1, 0, 0, 0), s.BorderColor(colBorder)).Children(func() {
						ui.Text("127.0.0.1:0").Style(s.Font(monoFont), s.FontSize(10.5), s.TextColor(colInkMuted))
						ui.Text("单机隔离").Style(s.FontSize(10.5), s.TextColor(colInkMuted))
					})
				})
			})
		})

		// Main column
		ui.ScrollView().Style(s.Grow(1), s.MinWidth(0), s.Height(s.Fill)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Dynamic(func() s.Attr {
				if isWide() {
					return stMainPadWide
				}
				return stMainPadCompact
			})).Children(func() {
				// Page header
				ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.End), s.Wrap(true), s.Gap(12)).Children(func() {
					ui.Column().Style(s.Gap(4)).Children(func() {
						ui.Text("我的 OpenWrt 设备").Style(s.FontSize(22), s.FontWeight(s.Bold), s.TextColor(colInk))
						ui.Text("启动时自动按优先级并发探活，跳过陌生网络冒牌网关，免密直达 LuCI 后台。").
							Style(s.FontSize(12.5), s.TextColor(colInkSecondary))
					})
					ui.Show(isWide, func() {
						ui.Row().Style(s.Gap(8)).Children(func() {
							ui.Box().Style(s.Padding(5, 10), s.Radius(6), s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder)).Children(func() {
								ui.Text("切设备 Cmd+Shift+L · 刷新 Cmd+R").Style(s.Font(monoFont), s.FontSize(11), s.TextColor(colInkSecondary))
							})
						})
					})
				})

				// Compact portrait trust strip (replaces left sidebar security card on < 760dp)
				ui.Show(isCompact, func() {
					dotCol := colVerified
					statusText := "系统钥匙串已就绪 · 仅 HTTPS :443 · SPKI 强校验"
					if !a.store.SecretsPersistent() {
						dotCol = colWarn
						statusText = "仅本次内存模式 · 仅 HTTPS :443 · SPKI 强校验"
					}
					ui.Row().Style(
						s.Width(s.Fill), s.Padding(10, 12), s.Radius(10),
						s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
						s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true),
					).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(7)).Children(func() {
							ui.Box().Style(s.Width(7), s.Height(7), s.Radius(999), s.Background(dotCol), s.NoShrink(true))
							ui.Text(statusText).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(colInkSecondary))
						})
						ui.Text("127.0.0.1:0").Style(s.Font(monoFont), s.FontSize(10.5), s.TextColor(colInkMuted))
					})
				})

				// Error / fallback banner if present (Doop Frame 04)
				ui.For(a.alertList, func(al *alertState) string {
					return fmt.Sprintf("%d|%s|%s|%s", al.Tone, al.DeviceID, al.Title, al.Body)
				}, func(al *alertState) {
					renderAlertBanner(al.Tone, al.Title, al.Body, func() {
						if al.DeviceID != "" {
							if dev, ok := a.store.GetDevice(al.DeviceID); ok {
								if al.Tone == toneDanger {
									renderButton("修改配置", stBtnDanger, func() { a.openEditDeviceForm(dev) })
									renderButton("重试一次", stBtnSecondary, func() { a.connectDevice(dev) })
								} else {
									renderButton("重试一次", stBtnPrimary, func() { a.connectDevice(dev) })
									renderButton("修改配置", stBtnSecondary, func() { a.openEditDeviceForm(dev) })
								}
							}
						}
						renderButton("关闭", stBtnGhost, func() {
							a.alert.Set(nil)
							a.failedDevID.Set("")
							a.failedKind.Set(failKindNone)
						})
					})
				})

				// Empty state or Device Cards
				ui.Show(func() bool { return len(a.devices.Get()) == 0 }, func() {
					ui.Column().Style(
						s.Width(s.Fill), s.Padding(44, 24), s.Radius(16),
						s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
						s.Align(s.Center), s.Gap(12),
					).Children(func() {
						ui.Text("还没有保存任何随身 WiFi 或路由器").Style(s.FontSize(17), s.FontWeight(s.Bold), s.TextColor(colInk))
						ui.Text("添加设备时只需填入 4 项字段：有序 IPv4 列表、用户名、密码与路由器 :443 公钥指纹。").
							Style(s.FontSize(13), s.TextColor(colInkSecondary))
						renderButton("+ 添加第一台 OpenWrt 设备", stBtnPrimary, func() { a.openNewDeviceForm() })
					})
				}, func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(14)).Children(func() {
						ui.For(a.deviceCardVMs, func(vm deviceCardVM) string { return vm.Key }, func(vm deviceCardVM) {
							a.renderDeviceCard(vm)
						})
					})
				})

				// Status footer
				ui.Row().Style(
					s.Width(s.Fill), s.Padding(12, 0, 0, 0),
					s.BorderWidth(1, 0, 0, 0), s.BorderColor(colBorder),
					s.Justify(s.SpaceBetween), s.Wrap(true), s.Gap(8),
				).Children(func() {
					ui.Text(func() string {
						if isWide() {
							return "并发鉴真窗口 150 ms · 禁系统代理 · " + a.store.Path()
						}
						return "并发鉴真窗口 150 ms · 禁系统代理"
					}).Style(s.Font(monoFont), s.FontSize(11), s.TextColor(colInkMuted))
					ui.Text("冷启动策略：直进默认主力设备").
						Style(s.FontSize(11), s.TextColor(colInkMuted))
				})
			})
		})
	})
}

func (a *App) renderDeviceCard(vm deviceCardVM) {
	dev := vm.Device
	isDef := vm.IsDef
	isAuthErr := vm.FailKind == failKindAuth
	isProbeErr := vm.FailKind == failKindProbe
	cardStyle := stCardBase
	if isAuthErr {
		cardStyle = stCardError
	} else if isProbeErr {
		cardStyle = stCardWarn
	} else if isDef {
		cardStyle = stCardDefault
	}

	lastHit := vm.LastHit
	lastRTT := vm.LastRTT

	ui.Column().Style(cardStyle).Children(func() {
		// Top row: identity + badges
		ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Start), s.Gap(12), s.Wrap(true)).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(12)).Children(func() {
				icBg, icFg := colSurfaceSubtle, colInk
				if isAuthErr {
					icBg, icFg = colDangerSoft, colDanger
				} else if isProbeErr {
					icBg, icFg = colWarnSoft, colWarn
				} else if isDef {
					icBg, icFg = colAccentSoft, colAccent
				}
				ui.Box().Style(
					s.Width(38), s.Height(38), s.Radius(9),
					s.Background(icBg), s.Align(s.Center), s.Justify(s.Center), s.NoShrink(true),
				).Children(func() {
					ui.Text("5G").Style(s.Font(monoFont), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(icFg))
				})
				ui.Column().Style(s.Gap(2)).Children(func() {
					ui.Text(dev.Name).Style(s.FontSize(16), s.FontWeight(s.Bold), s.TextColor(colInk))
					ui.Text(fmt.Sprintf("%s · HTTPS :443 · %d 个入口", dev.Username, len(dev.Endpoints))).
						Style(s.FontSize(12), s.TextColor(colInkMuted))
				})
			})

			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
				if isDef {
					renderBadge("默认主力", toneAccent)
				}
				if isAuthErr {
					renderBadge("登录失败", toneDanger)
				} else if isProbeErr {
					renderBadge("暂不可达", toneWarn)
				} else if lastRTT > 0 {
					renderBadge(fmt.Sprintf("上次直连 %d ms", lastRTT), toneVerified)
				} else {
					renderBadge("SPKI 已固定", toneVerified)
				}
			})
		})

		// Ordered endpoints strip
		ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Gap(8)).Children(func() {
			for i, ep := range dev.Endpoints {
				host := core.EndpointHostPort(ep)
				tone := toneNeutral
				note := ""
				if isAuthErr && lastHit == ep {
					tone = toneDanger
					note = "凭据被拒"
				} else if lastHit == ep && lastRTT > 0 {
					tone = toneVerified
					note = fmt.Sprintf("%d ms", lastRTT)
				}
				renderEndpointChip(fmt.Sprintf("#%d", i+1), host, note, tone)
			}
		})

		// Footer: SPKI prefix + action buttons
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(12, 0, 0, 0),
			s.BorderWidth(1, 0, 0, 0), s.BorderColor(colBorder),
			s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(10),
		).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(7)).Children(func() {
				ui.Box().Style(s.Padding(2, 6), s.Radius(4), s.Background(colVerifiedSoft)).Children(func() {
					ui.Text("SPKI").Style(s.Font(monoFont), s.FontSize(10), s.FontWeight(s.Bold), s.TextColor(colVerified))
				})
				ui.Text(dev.ShortSPKI()).Style(s.Font(monoFont), s.FontSize(11.5), s.TextColor(colInkSecondary))
			})

			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				if !isDef {
					renderButton("设为默认", stBtnGhost, func() {
						if err := a.store.SetDefaultDevice(dev.ID); err != nil {
							a.toast("设置默认设备失败：" + err.Error())
							return
						}
						a.reloadStore()
						a.toast("已将 " + dev.Name + " 设为启动默认主力")
					})
				}
				renderButton("编辑配置", stBtnGhost, func() { a.openEditDeviceForm(dev) })
				if isAuthErr {
					renderButton("修改密码", stBtnPrimary, func() { a.openEditDeviceForm(dev) })
					renderButton("重试连接", stBtnSecondary, func() { a.connectDevice(dev) })
				} else if isProbeErr {
					renderButton("重试连接", stBtnPrimary, func() { a.connectDevice(dev) })
				} else if isDef {
					renderButton("进入面板", stBtnPrimary, func() { a.connectDevice(dev) })
				} else {
					renderButton("进入面板", stBtnSecondary, func() { a.connectDevice(dev) })
				}
			})
		})
	})
}

// ============================================================================
// Layer 1: Add / Edit Device Config View (4 Core Fields, Doop Frame 02)
// ============================================================================

func (a *App) openNewDeviceForm() {
	a.editIsNew.Set(true)
	a.editDeviceID.Set("")
	a.editName.Set("")
	a.editMakeDef.Set(len(a.devices.Peek()) == 0)
	a.nextDraftKey++
	a.editEndpoints.Set([]endpointDraft{{Key: a.nextDraftKey, Value: ui.NewSignal("")}})
	a.editUsername.Set("root")
	a.editPassword.Set("")
	a.editPassMask.Set(true)
	a.editPassDirty.Set(true)
	a.editHasPass.Set(false)
	a.editSPKI.Set("")
	a.editError.Set("")
	a.editFetching.Set(false)
	a.screen.Set(screenEdit)
}

func (a *App) openEditDeviceForm(dev core.Device) {
	a.editIsNew.Set(false)
	a.editDeviceID.Set(dev.ID)
	a.editName.Set(dev.Name)
	a.editMakeDef.Set(a.defaultID.Peek() == dev.ID)

	drafts := make([]endpointDraft, 0, max(1, len(dev.Endpoints)))
	for _, ep := range dev.Endpoints {
		a.nextDraftKey++
		drafts = append(drafts, endpointDraft{Key: a.nextDraftKey, Value: ui.NewSignal(core.EndpointHostPort(ep))})
	}
	if len(drafts) == 0 {
		a.nextDraftKey++
		drafts = append(drafts, endpointDraft{Key: a.nextDraftKey, Value: ui.NewSignal("")})
	}
	a.editEndpoints.Set(drafts)
	a.editUsername.Set(dev.Username)

	existingPass, err := a.store.GetPassword(dev)
	a.editHasPass.Set(err == nil && existingPass != "")
	a.editPassword.Set(existingPass)
	a.editPassMask.Set(true)
	a.editPassDirty.Set(false)

	a.editSPKI.Set(dev.SPKISHA256)
	a.editError.Set("")
	a.editFetching.Set(false)
	a.screen.Set(screenEdit)
}

func (a *App) viewDeviceEdit() {
	c := ui.Current()
	size := c.Size()
	isWide := func() bool { return size.Get().Width >= wideBreakpoint }

	// Top header breadcrumb
	ui.Row().Style(stHeaderBar, s.Dynamic(func() s.Attr {
		if isWide() {
			return stHeaderPadWide
		}
		return stHeaderPadCompact
	})).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0), s.Shrink(1)).Children(func() {
			renderButton(func() string {
				if isWide() {
					return "< 返回设备列表"
				}
				return "< 返回"
			}, stBtnGhost, func() { a.screen.Set(screenList) })
			ui.Text("/").Style(s.TextColor(colInkMuted))
			ui.Text(func() string {
				if a.editIsNew.Get() {
					return "新增设备"
				}
				if isWide() {
					return "编辑设备 · " + a.editName.Get()
				}
				return "编辑配置"
			}).Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(colInk), s.NoWrap(true))
		})
		ui.Show(isWide, func() {
			ui.Switch(a.editMakeDef, "设为启动默认主力")
		}, func() {
			ui.Switch(a.editMakeDef, "默认主力")
		})
	})

	ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Align(s.Start), s.Wrap(true), s.Dynamic(func() s.Attr {
			if isWide() {
				return stEditOuterWide
			}
			return stEditOuterCompact
		})).Children(func() {
			// Left: Main 4-field form card
			ui.Column().Style(
				s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
				s.Radius(16),
				s.Dynamic(func() s.Attr {
					if isWide() {
						return stEditFormWide
					}
					return stEditFormCompact
				}),
			).Children(func() {
				ui.Column().Style(s.Gap(3)).Children(func() {
					ui.Text("设备连接配置").Style(s.FontSize(18), s.FontWeight(s.Bold), s.TextColor(colInk))
					ui.Text("4 项核心字段 · 密码存系统钥匙串，配置写私有目录 devices.json (0600)").
						Style(s.FontSize(12), s.TextColor(colInkMuted))
				})

				ui.For(func() []string {
					if msg := a.editError.Get(); msg != "" {
						return []string{msg}
					}
					return nil
				}, func(msg string) string { return msg }, func(msg string) {
					renderAlertBanner(toneDanger, "请核对配置项", msg, nil)
				})

				// Device name
				ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
					ui.Text("设备名称").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(colInk))
					ui.TextInput(a.editName).Placeholder("例如：ZTE U30 Air (64GB)").Style(stInput)
				})

				// Field 1: Ordered IPv4 list
				ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							renderBadge("字段 1", toneAccent)
							ui.Text("有序 IPv4 入口列表").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(colInk))
						})
						ui.Text("自动补全 https:// 与 :443 · 并发探活按顺序优先").Style(s.FontSize(11), s.TextColor(colInkMuted))
					})

					ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.For(a.editEndpoints, func(d endpointDraft) int { return d.Key }, func(draft endpointDraft) {
							ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Gap(8)).Children(func() {
								ui.Text(func() string {
									list := a.editEndpoints.Get()
									for i, item := range list {
										if item.Key == draft.Key {
											return fmt.Sprintf("#%d", i+1)
										}
									}
									return "#"
								}).Style(s.Width(28), s.Font(monoFont), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(colInkMuted))

								ui.TextInput(draft.Value).Placeholder("192.168.78.1 或 100.64.0.10").Style(s.Of(stInputMono, s.Grow(1)))

								renderButton("↑", stBtnGhost, func() { a.moveDraft(draft.Key, -1) })
								renderButton("↓", stBtnGhost, func() { a.moveDraft(draft.Key, +1) })
								renderButton("×", stBtnGhost, func() { a.removeDraft(draft.Key) })
							})
						})
					})

					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						renderButton("+ 添加备用 IPv4 地址", stBtnSecondary, func() {
							a.nextDraftKey++
							list := slices.Clone(a.editEndpoints.Peek())
							list = append(list, endpointDraft{Key: a.nextDraftKey, Value: ui.NewSignal("")})
							a.editEndpoints.Set(list)
						})
						ui.Text("v1 仅放行显式 IPv4 + HTTPS").Style(s.FontSize(11), s.TextColor(colInkMuted))
					})
				})

				// Field 2 & 3: Username + Password
				ui.Row().Style(s.Width(s.Fill), s.Gap(12), s.Wrap(true)).Children(func() {
					ui.Column().Style(s.Grow(1), s.MinWidth(140), s.Gap(6)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							renderBadge("字段 2", toneAccent)
							ui.Text("用户名").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(colInk))
						})
						ui.TextInput(a.editUsername).Placeholder("root").Style(stInputMono)
					})
					ui.Column().Style(s.Grow(2), s.MinWidth(200), s.Gap(6)).Children(func() {
						ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
								renderBadge("字段 3", toneAccent)
								ui.Text("登录密码").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(colInk))
							})
							renderButton(func() string {
								if a.editPassMask.Get() {
									return "显示密码"
								}
								return "隐藏密码"
							}, stBtnGhost, func() {
								a.editPassMask.Set(!a.editPassMask.Peek())
							})
						})
						ui.TextInput(a.editPassword).Password(a.editPassMask).Placeholder("LuCI root 密码").Style(stInput)
					})
				})

				// Field 4: SPKI SHA-256 fingerprint
				ui.Column().Style(s.Width(s.Fill), s.Gap(7)).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(6)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							renderBadge("字段 4", toneAccent)
							ui.Text("服务器公钥指纹 (SPKI SHA-256)").Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(colInk))
						})
						ui.Text("Base64 编码 · 唯一绑定此设备").Style(s.FontSize(11), s.TextColor(colInkMuted))
					})
					ui.TextInput(a.editSPKI).Placeholder("9YzaWtik5z352SjD20NjATWM8L/1gGI2pquVAfx/K1I=").Style(stInputMono)
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(8)).Children(func() {
						ui.Text("仅在 USB 直连或通过 SSH 核对一致后再保存，防止首次绑定误信冒牌网关").
							Style(s.FontSize(11.5), s.TextColor(colWarn))
						renderButton(func() string {
							if a.editFetching.Get() {
								return "正在读取指纹…"
							}
							return "从当前网络读取指纹"
						}, stBtnSecondary, a.fetchSPKIFromFirstEndpoint)
					})
				})

				// Form actions footer
				ui.Row().Style(
					s.Width(s.Fill), s.Padding(14, 0, 0, 0),
					s.BorderWidth(1, 0, 0, 0), s.BorderColor(colBorder),
					s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(10),
				).Children(func() {
					ui.Show(func() bool { return !a.editIsNew.Get() }, func() {
						renderButton("删除此设备", stBtnDanger, func() {
							id := a.editDeviceID.Peek()
							if err := a.store.DeleteDevice(id); err != nil {
								a.editError.Set("删除失败：" + err.Error())
								return
							}
							if a.failedDevID.Peek() == id {
								a.failedDevID.Set("")
								a.failedKind.Set(failKindNone)
								a.alert.Set(nil)
							}
							a.reloadStore()
							a.screen.Set(screenList)
							a.toast("已删除设备配置与钥匙串密码")
						})
					}, func() {
						ui.Spacer()
					})

					ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
						renderButton("取消", stBtnGhost, func() { a.screen.Set(screenList) })
						renderButton("保存并验真连接", stBtnPrimary, func() { a.saveDeviceForm(true) })
					})
				})
			})

			// Right: SSH out-of-band fingerprint guide & guarantees
			ui.Column().Style(s.Dynamic(func() s.Attr {
				if isWide() {
					return stEditGuideWide
				}
				return stEditGuideCompact
			})).Children(func() {
				ui.Column().Style(
					s.Width(s.Fill), s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
					s.Radius(16), s.Padding(18, 20), s.Gap(12),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						ui.Text("带外获取真实公钥指纹").Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(colInk))
						renderBadge("推荐 · SSH", toneNeutral)
					})
					ui.Text("通过已信任的 SSH 或 USB 控制台登录随身 WiFi，直接计算 uHTTPd 叶证书的 SPKI SHA-256 指纹：").
						Style(s.FontSize(12), s.TextColor(colInkSecondary), s.LineHeight(1.5))
					ui.Box().Style(
						s.Width(s.Fill), s.Padding(12, 13), s.Radius(10),
						s.Background(colDarkSurface),
					).Children(func() {
						ui.Text(core.SSHVerifyCommand).Style(
							s.Font(monoFont), s.FontSize(11), s.TextColor(colDarkInk), s.LineHeight(1.55),
						)
					})
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						ui.Text("复用私钥续签证书时指纹不变").Style(s.FontSize(11), s.TextColor(colInkMuted))
						renderButton("复制命令", stBtnSecondary, func() {
							c.WriteClipboard(core.SSHVerifyCommand)
							a.toast("已复制 OpenSSL 核验命令")
						})
					})
				})

				ui.Column().Style(
					s.Width(s.Fill), s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
					s.Radius(16), s.Padding(18, 20), s.Gap(10),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center)).Children(func() {
						ui.Text("防钓鱼与隔离保证").Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(colInk))
						renderBadge("v1.0 基线", toneVerified)
					})
					for _, item := range []string{
						"强校验叶证书 SPKI 公钥：陌生 Wi-Fi 撞同名 IP 自动跳过，零密码外发。",
						"证书过期不锁死：只要公钥匹配，顶部温和提示仍可正常进入后台续签。",
						"禁止重复指纹：同一 SPKI 不允许绑定两台不同设备。",
						"错密单次即停：密码不对时立即回退到列表页并高亮提示。",
					} {
						ui.Row().Style(s.Gap(8), s.Align(s.Start)).Children(func() {
							ui.Box().Style(s.Width(6), s.Height(6), s.Radius(999), s.Background(colVerified), s.Margin(6, 0, 0, 0), s.NoShrink(true))
							ui.Text(item).Style(s.FontSize(12), s.TextColor(colInkSecondary), s.LineHeight(1.45), s.Grow(1))
						})
					}
				})
			})
		})
	})
}

func (a *App) moveDraft(key int, delta int) {
	list := slices.Clone(a.editEndpoints.Peek())
	for i, d := range list {
		if d.Key == key {
			j := i + delta
			if j >= 0 && j < len(list) {
				list[i], list[j] = list[j], list[i]
				a.editEndpoints.Set(list)
			}
			return
		}
	}
}

func (a *App) removeDraft(key int) {
	list := slices.Clone(a.editEndpoints.Peek())
	if len(list) <= 1 {
		a.toast("至少需要保留 1 个 IPv4 入口")
		return
	}
	out := make([]endpointDraft, 0, len(list)-1)
	for _, d := range list {
		if d.Key != key {
			out = append(out, d)
		}
	}
	a.editEndpoints.Set(out)
}

func (a *App) fetchSPKIFromFirstEndpoint() {
	if a.editFetching.Peek() {
		return
	}
	var target string
	for _, d := range a.editEndpoints.Peek() {
		if v := strings.TrimSpace(d.Value.Peek()); v != "" {
			target = v
			break
		}
	}
	if target == "" {
		a.editError.Set("请先在「字段 1」填入至少一个 IPv4 地址，再读取指纹。")
		return
	}
	a.editError.Set("")
	a.editFetching.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		info, err := core.FetchEndpointCert(ctx, target)
		a.postUI(func() {
			a.editFetching.Set(false)
			if err != nil {
				a.editError.Set("读取指纹失败：" + err.Error())
				return
			}
			a.editSPKI.Set(info.SPKISHA256)
			msg := fmt.Sprintf("已读取 %s 证书指纹，请务必通过 SSH 核对一致后再保存", target)
			if info.Expired {
				msg += "（证书已过期）"
			}
			a.toast(msg)
		})
	}()
}

func (a *App) saveDeviceForm(andConnect bool) {
	a.editError.Set("")
	endpoints := make([]string, 0, len(a.editEndpoints.Peek()))
	for _, d := range a.editEndpoints.Peek() {
		if v := strings.TrimSpace(d.Value.Peek()); v != "" {
			endpoints = append(endpoints, v)
		}
	}
	dev := core.Device{
		ID:         a.editDeviceID.Peek(),
		Name:       a.editName.Peek(),
		Endpoints:  endpoints,
		Username:   a.editUsername.Peek(),
		SPKISHA256: a.editSPKI.Peek(),
	}
	pass := a.editPassword.Peek()
	saved, err := a.store.UpsertDevice(dev, pass, true, a.editMakeDef.Peek())
	if err != nil {
		a.editError.Set(err.Error())
		return
	}
	if a.failedDevID.Peek() == saved.ID {
		a.failedDevID.Set("")
		a.failedKind.Set(failKindNone)
		a.alert.Set(nil)
	}
	a.reloadStore()
	if andConnect {
		a.connectDevice(saved)
	} else {
		a.screen.Set(screenList)
	}
}

// ============================================================================
// Probing & Anti-Phishing Interception View (Doop Frame 03)
// ============================================================================

func (a *App) connectDevice(dev core.Device) {
	a.teardownSession()
	gen := a.sessionGen.Add(1)

	pass, err := a.store.GetPassword(dev)
	if err != nil && !errors.Is(err, core.ErrSecretNotFound) {
		a.showAuthFallback(dev, "读取系统钥匙串密码失败："+err.Error())
		return
	}

	a.probeDevice.Set(dev)
	a.probeResults.Set(nil)
	a.probeStageMsg.Set("正在按优先级并发鉴真探活（TLS + SPKI 指纹校验）…")
	a.screen.Set(screenProbing)

	ctx, cancel := context.WithCancel(context.Background())
	a.probeCancel = cancel

	go func() {
		summary, probeErr := core.ProbeDevice(ctx, dev, core.ProbeOptions{
			EndpointTimeout: core.DefaultProbeTimeout,
			GraceWindow:     core.DefaultGraceWindow,
			OnUpdate: func(res []core.EndpointProbeResult) {
				if a.sessionGen.Load() != gen {
					return
				}
				a.postUI(func() {
					if a.sessionGen.Load() != gen {
						return
					}
					a.probeResults.Set(res)
				})
			},
		})
		if a.sessionGen.Load() != gen || errors.Is(probeErr, context.Canceled) {
			return
		}
		if probeErr != nil || summary == nil || summary.Selected == nil {
			var parts []string
			if summary != nil {
				for _, r := range summary.Results {
					parts = append(parts, fmt.Sprintf("#%d %s: %s", r.Index+1, r.Host, r.Detail))
				}
			}
			body := strings.Join(parts, " ｜ ")
			if body == "" && probeErr != nil {
				body = probeErr.Error()
			}
			a.postUI(func() {
				if a.sessionGen.Load() != gen {
					return
				}
				a.failedDevID.Set(dev.ID)
				a.failedKind.Set(failKindProbe)
				a.alert.Set(&alertState{
					DeviceID: dev.ID,
					Tone:     toneWarn,
					Title:    fmt.Sprintf("无法连接 %s：全部入口不可达或公钥不匹配", dev.Name),
					Body:     body,
				})
				a.screen.Set(screenList)
			})
			return
		}

		winner := *summary.Selected
		a.postUI(func() {
			if a.sessionGen.Load() != gen {
				return
			}
			a.probeStageMsg.Set(fmt.Sprintf("已命中 #%d %s (%d ms)，正在串行自动代登 (1/1)…",
				winner.Index+1, winner.Host, max(1, winner.Latency.Milliseconds())))
		})

		proxy, err := core.StartSessionProxy(ctx, gen, dev, winner.Endpoint, pass, core.SessionCallbacks{
			OnAuthFailed: func(af *core.AuthFailedError) {
				a.postUI(func() {
					if a.sessionGen.Load() != gen {
						return
					}
					a.teardownSession()
					a.recordHit(dev.ID, winner.Endpoint, 0)
					a.showAuthFallback(dev, af.Reason)
				})
			},
			OnWriteNotReplayed: func(path string) {
				a.postUI(func() {
					if a.sessionGen.Load() != gen {
						return
					}
					a.toast("会话已恢复，请确认刚才的操作后重新提交（" + path + "）")
				})
			},
			OnCertWarning: func(info core.CertInfo) {
				a.postUI(func() {
					if a.sessionGen.Load() != gen {
						return
					}
					a.certExpired.Set(true)
					a.certNotAfter.Set(info.NotAfter.Format("2006-01-02"))
				})
			},
			OnUpstreamError: func(string, error) {
				a.postUI(func() {
					if a.sessionGen.Load() != gen {
						return
					}
					a.triggerReprobe("upstream-error", false)
				})
			},
		})
		if err != nil {
			if a.sessionGen.Load() != gen {
				return
			}
			reason := err.Error()
			var af *core.AuthFailedError
			if errors.As(err, &af) {
				reason = af.Reason
			}
			a.postUI(func() {
				if a.sessionGen.Load() != gen {
					return
				}
				a.recordHit(dev.ID, winner.Endpoint, 0)
				a.showAuthFallback(dev, reason)
			})
			return
		}

		if a.sessionGen.Load() != gen {
			_ = proxy.Close()
			return
		}

		_ = a.store.MarkLastDevice(dev.ID)
		a.postUI(func() {
			if a.sessionGen.Load() != gen {
				_ = proxy.Close()
				return
			}
			a.enterLuCISession(gen, dev, winner, proxy)
		})
	}()
}

func (a *App) recordHit(deviceID, endpoint string, rttMs int64) {
	hm := make(map[string]string, len(a.lastHitMap.Peek())+1)
	for k, v := range a.lastHitMap.Peek() {
		hm[k] = v
	}
	hm[deviceID] = endpoint
	a.lastHitMap.Set(hm)

	rm := make(map[string]int64, len(a.lastRTTMap.Peek())+1)
	for k, v := range a.lastRTTMap.Peek() {
		rm[k] = v
	}
	rm[deviceID] = rttMs
	a.lastRTTMap.Set(rm)
}

func (a *App) showAuthFallback(dev core.Device, reason string) {
	a.failedDevID.Set(dev.ID)
	a.failedKind.Set(failKindAuth)
	a.alert.Set(&alertState{
		DeviceID: dev.ID,
		Tone:     toneDanger,
		Title:    fmt.Sprintf("登录 %s 失败：%s", dev.Name, reason),
		Body:     "已立刻停止自动重试（绝不死循环，也不切其他 IP 撞库）。请点击「修改配置」核对用户名或密码后重试。",
	})
	a.screen.Set(screenList)
}

func (a *App) enterLuCISession(gen uint64, dev core.Device, winner core.EndpointProbeResult, proxy *core.SessionProxy) {
	a.activeProxy = proxy
	a.activeDevice.Set(dev)
	a.activeEndpoint.Set(winner.Host)
	a.failedDevID.Set("")
	a.failedKind.Set(failKindNone)
	a.alert.Set(nil)
	a.recordHit(dev.ID, winner.Endpoint, max(1, winner.Latency.Milliseconds()))

	if winner.Cert != nil && winner.Cert.Expired {
		a.certExpired.Set(true)
		a.certNotAfter.Set(winner.Cert.NotAfter.Format("2006-01-02"))
	}

	// Desktop: isolated ephemeral session + pre-injected HttpOnly Strict cookie.
	// Mobile (Android): falls back to 5-second one-time /__bootstrap?n=<token>.
	startURL := proxy.BootstrapURL()
	pageOpts := mygo.PageOptions{
		Untrusted: true,
	}

	ephem := mygo.NewEphemeralSession()
	cookieErr := ephem.Cookies.Set(mygo.Cookie{
		Name:     core.LocalSessionCookieName,
		Value:    proxy.SessionCookieValue(),
		Domain:   "127.0.0.1",
		Path:     "/",
		HTTPOnly: true,
		SameSite: mygo.CookieSameSiteStrict,
	})
	if cookieErr == nil {
		pageOpts.Session = ephem
		startURL = proxy.EntryURL()
	} else if !errors.Is(cookieErr, errors.ErrUnsupported) {
		// Fall back cleanly to one-time bootstrap URL if cookie pre-set failed.
		startURL = proxy.BootstrapURL()
	}

	wv, err := a.win.NewWebView(mygo.WebViewOptions{
		URL:             startURL,
		Page:            pageOpts,
		BackgroundColor: "#F3F5F8",
	})
	if err != nil {
		_ = proxy.Close()
		a.activeProxy = nil
		a.showAuthFallback(dev, "创建 WebView 失败："+err.Error())
		return
	}

	localPort := proxy.Port()
	pg := wv.Page()
	pg.OnDidNavigate(func(string) {
		a.postUI(func() {
			if a.sessionGen.Load() == gen {
				a.navTick.Update(func(n int) int { return n + 1 })
			}
		})
	})
	pg.OnWillNavigate(func(e *mygo.NavigateEvent) {
		switch core.ClassifyWebViewURL(e.URL, localPort) {
		case core.NavAllowInWebView:
			return
		case core.NavOpenExternal:
			e.PreventDefault()
			if e.UserInitiated {
				_ = mygo.Shell.OpenExternal(e.URL)
			}
		default:
			// Blocks foreign loopback ports (e.g. ttyd :7681) and plain http://
			e.PreventDefault()
		}
	})
	pg.SetWindowOpenHandler(func(req mygo.WindowOpenRequest) *mygo.WindowOptions {
		if req.UserInitiated && core.ClassifyWebViewURL(req.URL, localPort) == core.NavOpenExternal {
			_ = mygo.Shell.OpenExternal(req.URL)
		}
		return nil
	})

	a.activeWebView.Set(wv)
	a.screen.Set(screenLuCI)
}

func (a *App) viewProbing() {
	c := ui.Current()
	size := c.Size()
	isWide := func() bool { return size.Get().Width >= wideBreakpoint }

	mismatchList := func() []core.EndpointProbeResult {
		for _, r := range a.probeResults.Get() {
			if r.Status == core.ProbeSPKIMismatch {
				return []core.EndpointProbeResult{r}
			}
		}
		return nil
	}

	ui.Row().Style(stHeaderBar, s.Dynamic(func() s.Attr {
		if isWide() {
			return stHeaderPadWide
		}
		return stHeaderPadCompact
	})).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
			ui.Text("LuCI Shell").Style(s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(colInk))
		})
		ui.Show(func() bool { return len(mismatchList()) > 0 }, func() {
			renderBadge("已拦截冒牌同 IP 网关", toneWarn)
		}, func() {
			renderBadge("SPKI 并发鉴真中", toneAccent)
		})
	})

	ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Padding(24)).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill), s.MaxWidth(720),
			s.Background(colSurface), s.BorderWidth(1), s.BorderColor(colBorder),
			s.Radius(16), s.Padding(26, 28), s.Gap(18),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Start), s.Gap(12)).Children(func() {
				ui.Column().Style(s.Gap(4)).Children(func() {
					ui.Text(func() string { return "正在连接 " + a.probeDevice.Get().Name }).Style(s.FontSize(19), s.FontWeight(s.Bold), s.TextColor(colInk))
					ui.Text(func() string { return "期望公钥指纹 " + a.probeDevice.Get().ShortSPKI() + " · 150 ms 优先级窗口" }).
						Style(s.Font(monoFont), s.FontSize(12), s.TextColor(colInkSecondary))
				})
				renderBadge("HTTPS :443", toneVerified)
			})

			ui.For(mismatchList, func(r core.EndpointProbeResult) string {
				return fmt.Sprintf("%d:%s:%s", r.Index, r.Host, r.ActualSPKI)
			}, func(r core.EndpointProbeResult) {
				renderAlertBanner(toneWarn,
					fmt.Sprintf("检测到 #%d (%s) 公钥不匹配（疑似陌生 Wi-Fi 网关）", r.Index+1, r.Host),
					"已拦截并静默跳过此入口，未发送任何用户名、密码或 Cookie，继续匹配列表中真实设备入口。",
					nil,
				)
			})

			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				ui.For(a.probeResults, func(r core.EndpointProbeResult) string {
					return fmt.Sprintf("%d|%s|%s|%d|%s", r.Index, r.Status, r.Detail, r.Latency, r.ActualSPKI)
				}, func(r core.EndpointProbeResult) {
					bg, bdr, tone, tag := colGround, colBorder, toneNeutral, "探测中"
					switch r.Status {
					case core.ProbeSPKIMismatch:
						bg, bdr, tone, tag = colWarnSoft, colWarnBorder, toneWarn, "已拦截"
					case core.ProbeReady:
						bg, bdr, tone, tag = colVerifiedSoft, colVerifiedBdr, toneVerified, "已选用"
					case core.ProbeCancelled:
						tag = "已取消"
					case core.ProbeTimeout:
						tag = "超时"
					case core.ProbeUnreachable, core.ProbeNotLuCI:
						tag = "不可达"
					}
					ui.Row().Style(
						s.Width(s.Fill), s.Padding(12, 14), s.Radius(10),
						s.Background(bg), s.BorderWidth(1), s.BorderColor(bdr),
						s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(12),
					).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(12), s.Grow(1)).Children(func() {
							ui.Text(fmt.Sprintf("#%d", r.Index+1)).Style(s.Font(monoFont), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(colInkMuted))
							ui.Text(r.Host).Style(s.Font(monoFont), s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(colInk), s.Width(145))
							ui.Column().Style(s.Gap(2), s.Grow(1)).Children(func() {
								detail := r.Detail
								if detail == "" {
									detail = "TLS 握手与 SPKI 校验中…"
								}
								ui.Text(detail).Style(s.FontSize(12.5), s.TextColor(colInkSecondary))
								if r.ActualSPKI != "" {
									ui.Text("实收指纹：" + r.ActualSPKI).Style(s.Font(monoFont), s.FontSize(10.5), s.TextColor(colWarn))
								}
							})
						})
						renderBadge(tag, tone)
					})
				})
			})

			ui.Row().Style(
				s.Width(s.Fill), s.Padding(12, 0, 0, 0),
				s.BorderWidth(1, 0, 0, 0), s.BorderColor(colBorder),
				s.Justify(s.SpaceBetween), s.Align(s.Center),
			).Children(func() {
				ui.Text(a.probeStageMsg).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(colVerified))
				renderButton("取消并返回列表", stBtnSecondary, func() {
					a.cancelProbe()
					a.screen.Set(screenList)
				})
			})
		})
	})
}

// ============================================================================
// Layer 2: LuCI WebView + Ultra-Slim Top Switcher Capsule (Doop Frame 05)
// ============================================================================

type capsuleVM struct {
	Key     string
	Label   string
	Compact bool
}

func (a *App) viewLuCI() {
	c := ui.Current()
	size := c.Size()
	isWide := func() bool { return size.Get().Width >= wideBreakpoint }

	buildSwitcherMenu := func(m *ui.Menu) {
		dev := a.activeDevice.Peek()
		for _, d := range a.devices.Peek() {
			target := d
			prefix := "  "
			if target.ID == dev.ID {
				prefix = "● "
			}
			m.Item(prefix + target.Name).OnClick(func() {
				if target.ID != dev.ID {
					a.connectDevice(target)
				}
			})
		}
		m.Separator()
		m.Item("重新探测最优入口").OnClick(func() {
			a.triggerReprobe("manual", true)
		})
		m.Item("返回设备列表与配置").OnClick(func() {
			a.teardownSession()
			a.screen.Set(screenList)
		})
		m.Item("编辑当前设备配置").OnClick(func() {
			a.teardownSession()
			a.openEditDeviceForm(dev)
		})
		m.Item("刷新面板").OnClick(func() {
			if v := a.activeWebView.Peek(); v != nil && !v.IsDestroyed() {
				v.Page().Reload()
			}
		})
		m.Separator()
		m.Item("退出当前会话并销毁代理").OnClick(func() {
			a.teardownSession()
			a.screen.Set(screenList)
			a.toast("已销毁本地回环代理与上游会话")
		})
	}

	// Ultra-slim 36px native top bar
	ui.Row().Style(stSlimBar, s.Dynamic(func() s.Attr {
		if isWide() {
			return stSlimBarPadWide
		}
		return stSlimBarPadCompact
	})).Children(func() {
		// Left: Back & Reload buttons
		ui.Row().Style(s.Align(s.Center), s.Gap(4), s.NoShrink(true)).Children(func() {
			renderButton("< 返回", stBtnSlimGhost, a.handleBack)
			renderButton("刷新", stBtnSlimGhost, func() {
				if v := a.activeWebView.Peek(); v != nil && !v.IsDestroyed() {
					v.Page().Reload()
				}
			})
		})

		// Center/Right: Reactive dark switching capsule.
		// Scoped to a 1-item ui.For so upstream IP hot-swaps update the capsule
		// instantaneously without rebuilding or reloading the WebView below.
		// PopoverMenuButton already renders a native chevron via dropArrow(c).
		ui.For(func() []capsuleVM {
			dev := a.activeDevice.Get()
			ep := a.activeEndpoint.Get()
			exp := a.certExpired.Get()
			wide := isWide()
			var label string
			if exp {
				label = fmt.Sprintf("! %s · %s", dev.Name, ep)
			} else if wide {
				label = fmt.Sprintf("SPKI %s · %s", dev.Name, ep)
			} else {
				label = fmt.Sprintf("%s · %s", dev.Name, ep)
			}
			return []capsuleVM{{
				Key:     fmt.Sprintf("%t|%s", wide, label),
				Label:   label,
				Compact: !wide,
			}}
		}, func(vm capsuleVM) string { return vm.Key }, func(vm capsuleVM) {
			if !vm.Compact {
				ui.PopoverMenuButton(vm.Label, buildSwitcherMenu).Style(
					s.Height(26),
					s.Padding(0, 12),
					s.Radius(999),
					s.Background(colDarkSurface),
					s.TextColor(colDarkInk),
					s.FontSize(12),
					s.FontWeight(s.Semibold),
				)
			} else {
				ui.PopoverMenuButton(vm.Label, buildSwitcherMenu).Style(
					s.Height(26),
					s.Padding(0, 10),
					s.Radius(999),
					s.Background(colDarkSurface),
					s.TextColor(colDarkInk),
					s.FontSize(11.5),
					s.FontWeight(s.Semibold),
					s.MinWidth(0),
					s.Shrink(1),
				)
			}
		})

		// Right: Local loopback info (shown only on wide desktop/landscape widths)
		ui.Show(isWide, func() {
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.NoShrink(true)).Children(func() {
				portText := ""
				if a.activeProxy != nil {
					portText = fmt.Sprintf("127.0.0.1:%d", a.activeProxy.Port())
				}
				ui.Text(portText).Style(s.Font(monoFont), s.FontSize(11), s.TextColor(colInkMuted))
			})
		})
	})

	// Spec §3.1: Friendly non-blocking expired-cert banner when SPKI still matches
	ui.Show(func() bool { return a.certExpired.Get() && !a.certDismissed.Get() }, func() {
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(7, 14),
			s.Background(colWarnSoft),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(colWarnBorder),
			s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10),
			s.NoShrink(true),
		).Children(func() {
			ui.Text(func() string {
				return fmt.Sprintf("路由器证书已于 %s 过期（但 SPKI 公钥指纹仍匹配），当前可安全操作，建议择机通过 SSH 续签", a.certNotAfter.Get())
			}).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(colWarn))
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				renderButton("复制核验命令", stBtnSecondary, func() {
					c.WriteClipboard(core.SSHVerifyCommand)
					a.toast("已复制 OpenSSL 核验命令")
				})
				renderButton("忽略", stBtnGhost, func() { a.certDismissed.Set(true) })
			})
		})
	})

	// Embedded full-bleed Untrusted LuCI WebView
	ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.MinHeight(0)).Children(func() {
		ui.Show(func() bool { return a.activeWebView.Get() != nil }, func() {
			wv := a.activeWebView.Get()
			if wv != nil {
				ui.WebView(wv).Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
			}
		})
	})
}
