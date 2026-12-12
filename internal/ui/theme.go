package ui

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Precision Radio Instrument design tokens matching the Doop canvas
// (https://doop.design/c/-R-XXA7E6x).
var (
	colGround        = s.Hex("#F3F5F8")
	colSurface       = s.Hex("#FFFFFF")
	colSurfaceSubtle = s.Hex("#ECEFF4")
	colBorder        = s.Hex("#DDE2EB")
	colBorderStrong  = s.Hex("#C4CCD8")
	colInk           = s.Hex("#10151E")
	colInkSecondary  = s.Hex("#4B5566")
	colInkMuted      = s.Hex("#7B8597")
	colAccent        = s.Hex("#1A56DB")
	colAccentHover   = s.Hex("#1444B3")
	colAccentSoft    = s.Hex("#EBF2FF")
	colAccentBorder  = s.Hex("#B9D0FA")
	colVerified      = s.Hex("#0E8A5F")
	colVerifiedSoft  = s.Hex("#E6F7F0")
	colVerifiedBdr   = s.Hex("#B4E5D2")
	colWarn          = s.Hex("#B85E08")
	colWarnSoft      = s.Hex("#FEF4E4")
	colWarnBorder    = s.Hex("#F2D09E")
	colDanger        = s.Hex("#C82838")
	colDangerSoft    = s.Hex("#FDEEEF")
	colDangerBorder  = s.Hex("#F3C4C9")
	colDarkSurface   = s.Hex("#171C26")
	colDarkInk       = s.Hex("#F1F5F9")
	colDarkMuted     = s.Hex("#CBD5E1")
	colEmeraldBright = s.Hex("#34D399")
	colAmberBright   = s.Hex("#FBBF24")
)

const (
	monoFont               = "JetBrains Mono, SF Mono, Menlo, monospace"
	wideBreakpoint float32 = 760
)

var (
	stFill = s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Background(colGround), s.TextColor(colInk))

	stHeaderBar = s.Of(
		s.Width(s.Fill),
		s.Height(52),
		s.Background(colSurface),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(colBorder),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.NoShrink(true),
	)

	stHeaderPadWide    = s.Padding(0, 20)
	stHeaderPadCompact = s.Padding(0, 14)

	stMainPadWide    = s.Of(s.Padding(24, 30), s.Gap(18))
	stMainPadCompact = s.Of(s.Padding(16, 14), s.Gap(14))

	stEditOuterWide    = s.Of(s.Padding(22, 28), s.Gap(20))
	stEditOuterCompact = s.Of(s.Padding(14, 14), s.Gap(14))

	stEditFormWide    = s.Of(s.Grow(1), s.MinWidth(380), s.Padding(22, 24), s.Gap(16))
	stEditFormCompact = s.Of(s.Width(s.Fill), s.Grow(0), s.MinWidth(0), s.Padding(16, 16), s.Gap(14))

	stEditGuideWide    = s.Of(s.Width(350), s.MinWidth(280), s.NoShrink(true), s.Gap(14))
	stEditGuideCompact = s.Of(s.Width(s.Fill), s.MinWidth(0), s.NoShrink(false), s.Gap(12))

	stSlimBar = s.Of(
		s.Width(s.Fill),
		s.Height(36),
		s.Background(colSurfaceSubtle),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(colBorder),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.NoShrink(true),
	)

	stSlimBarPadWide    = s.Of(s.Padding(0, 12), s.Gap(8))
	stSlimBarPadCompact = s.Of(s.Padding(0, 8), s.Gap(6))

	stBtnSlimGhost = s.Of(
		s.Padding(4, 8),
		s.Radius(6),
		s.TextColor(colInkSecondary),
		s.FontSize(12.5),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(colSurfaceSubtle), s.TextColor(colInk)),
	)

	stSidebar = s.Of(
		s.Width(232),
		s.Height(s.Fill),
		s.Background(colSurface),
		s.BorderWidth(0, 1, 0, 0),
		s.BorderColor(colBorder),
		s.Padding(18, 14),
		s.Justify(s.SpaceBetween),
		s.NoShrink(true),
	)

	stCardBase = s.Of(
		s.Width(s.Fill),
		s.Background(colSurface),
		s.BorderWidth(1),
		s.BorderColor(colBorder),
		s.Radius(14),
		s.Padding(18, 20),
		s.Gap(12),
	)

	stCardDefault = s.Of(
		stCardBase,
		s.BorderColor(colAccentBorder),
	)

	stCardError = s.Of(
		stCardBase,
		s.BorderColor(colDangerBorder),
	)

	stCardWarn = s.Of(
		stCardBase,
		s.BorderColor(colWarnBorder),
	)

	stBtnPrimary = s.Of(
		s.Padding(8, 14),
		s.Radius(8),
		s.Background(colAccent),
		s.TextColor(colSurface),
		s.FontSize(13),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(colAccentHover)),
	)

	stBtnSecondary = s.Of(
		s.Padding(7, 13),
		s.Radius(8),
		s.Background(colSurface),
		s.BorderWidth(1),
		s.BorderColor(colBorderStrong),
		s.TextColor(colInk),
		s.FontSize(13),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(colSurfaceSubtle)),
	)

	stBtnGhost = s.Of(
		s.Padding(7, 11),
		s.Radius(8),
		s.TextColor(colInkSecondary),
		s.FontSize(13),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(colSurfaceSubtle), s.TextColor(colInk)),
	)

	stBtnDanger = s.Of(
		s.Padding(7, 13),
		s.Radius(8),
		s.Background(colDangerSoft),
		s.BorderWidth(1),
		s.BorderColor(colDangerBorder),
		s.TextColor(colDanger),
		s.FontSize(13),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(s.Hex("#FAD8DC"))),
	)

	stInput = s.Of(
		s.Width(s.Fill),
		s.Height(38),
		s.Padding(0, 12),
		s.Radius(8),
		s.Background(colSurface),
		s.BorderWidth(1),
		s.BorderColor(colBorderStrong),
		s.TextColor(colInk),
		s.FontSize(13.5),
		s.Focused(s.BorderColor(colAccent)),
	)

	stInputMono = s.Of(
		stInput,
		s.Font(monoFont),
		s.FontSize(12.5),
	)
)

type badgeTone int

const (
	toneVerified badgeTone = iota
	toneAccent
	toneWarn
	toneDanger
	toneNeutral
)

func renderBadge(label string, tone badgeTone) {
	var bg, fg s.Color
	switch tone {
	case toneVerified:
		bg, fg = colVerifiedSoft, colVerified
	case toneAccent:
		bg, fg = colAccentSoft, colAccent
	case toneWarn:
		bg, fg = colWarnSoft, colWarn
	case toneDanger:
		bg, fg = colDangerSoft, colDanger
	default:
		bg, fg = colSurfaceSubtle, colInkSecondary
	}
	ui.Row().Style(
		s.Align(s.Center),
		s.Gap(6),
		s.Padding(4, 9),
		s.Radius(999),
		s.Background(bg),
		s.NoShrink(true),
	).Children(func() {
		ui.Box().Style(s.Width(6), s.Height(6), s.Radius(999), s.Background(fg))
		ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(fg), s.NoWrap(true))
	})
}

func renderEndpointChip(rank, addr, note string, tone badgeTone) {
	bg, bdr, accent := colSurfaceSubtle, colBorder, colInkSecondary
	switch tone {
	case toneVerified:
		bg, bdr, accent = colVerifiedSoft, colVerifiedBdr, colVerified
	case toneWarn:
		bg, bdr, accent = colWarnSoft, colWarnBorder, colWarn
	case toneDanger:
		bg, bdr, accent = colDangerSoft, colDangerBorder, colDanger
	}
	ui.Row().Style(
		s.Align(s.Center),
		s.Gap(7),
		s.Padding(5, 10),
		s.Radius(6),
		s.Background(bg),
		s.BorderWidth(1),
		s.BorderColor(bdr),
	).Children(func() {
		ui.Text(rank).Style(s.Font(monoFont), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(accent))
		ui.Text(addr).Style(s.Font(monoFont), s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(colInk))
		if note != "" {
			ui.Text(note).Style(s.FontSize(11), s.TextColor(accent))
		}
	})
}

func renderButton[V ui.StringValue](label V, style s.Attr, onClick func()) ui.Element {
	return ui.Box().Focusable().Role(ui.RoleButton).
		Style(s.Of(style, s.Align(s.Center), s.Justify(s.Center), s.NoShrink(true))).
		OnClick(onClick).
		Children(func() {
			ui.Text(label).Style(s.NoWrap(true))
		})
}

func renderAlertBanner(tone badgeTone, title, body string, actions func()) {
	bg, bdr, fg := colDangerSoft, colDangerBorder, colDanger
	if tone == toneWarn {
		bg, bdr, fg = colWarnSoft, colWarnBorder, colWarn
	} else if tone == toneAccent {
		bg, bdr, fg = colAccentSoft, colAccentBorder, colAccent
	}
	ui.Row().Style(
		s.Width(s.Fill),
		s.Padding(14, 16),
		s.Radius(12),
		s.Background(bg),
		s.BorderWidth(1),
		s.BorderColor(bdr),
		s.Align(s.Center),
		s.Gap(12),
		s.Wrap(true),
	).Children(func() {
		ui.Box().Style(
			s.Width(28),
			s.Height(28),
			s.Radius(8),
			s.Background(colSurface),
			s.BorderWidth(1),
			s.BorderColor(bdr),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.NoShrink(true),
		).Children(func() {
			ui.Text("!").Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(fg))
		})
		ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(2)).Children(func() {
			ui.Text(title).Style(s.FontSize(13.5), s.FontWeight(s.Bold), s.TextColor(fg))
			if body != "" {
				ui.Text(body).Style(s.FontSize(12), s.TextColor(colInkSecondary), s.LineHeight(1.45))
			}
		})
		if actions != nil {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.NoShrink(true)).Children(actions)
		}
	})
}
