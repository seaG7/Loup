package design

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var (
	hexColorRe     = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	rgbColorRe     = regexp.MustCompile(`^rgba?\(\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)`)
	hslColorRe     = regexp.MustCompile(`^hsla?\(\s*([0-9.]+)(?:deg)?\s*[,\s]\s*([0-9.]+)%\s*[,\s]\s*([0-9.]+)%`)
	bareHSLRe      = regexp.MustCompile(`^([0-9.]+)\s+([0-9.]+)%\s+([0-9.]+)%`)
	oklchColorRe   = regexp.MustCompile(`^oklch\(\s*([0-9.]+)(%?)\s+([0-9.]+)\s+([0-9.]+)`)
)

// ParseColorToRGB parses CSS hex (#rgb/#rrggbb), rgb(), hsl(), shadcn bare HSL triplets (`222.2 84% 4.9%`),
// and Tailwind v4 `oklch(L C H)` into sRGB (0..255).
func ParseColorToRGB(raw string) (uint8, uint8, uint8, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, 0, false
	}
	if m := hexColorRe.FindStringSubmatch(s); len(m) == 2 {
		h := m[1]
		if len(h) == 3 {
			r, _ := strconv.ParseUint(strings.Repeat(h[0:1], 2), 16, 8)
			g, _ := strconv.ParseUint(strings.Repeat(h[1:2], 2), 16, 8)
			b, _ := strconv.ParseUint(strings.Repeat(h[2:3], 2), 16, 8)
			return uint8(r), uint8(g), uint8(b), true
		}
		r, _ := strconv.ParseUint(h[0:2], 16, 8)
		g, _ := strconv.ParseUint(h[2:4], 16, 8)
		b, _ := strconv.ParseUint(h[4:6], 16, 8)
		return uint8(r), uint8(g), uint8(b), true
	}
	if m := rgbColorRe.FindStringSubmatch(s); len(m) == 4 {
		r, err1 := strconv.ParseFloat(m[1], 64)
		g, err2 := strconv.ParseFloat(m[2], 64)
		b, err3 := strconv.ParseFloat(m[3], 64)
		if err1 == nil && err2 == nil && err3 == nil {
			return clampU8(r), clampU8(g), clampU8(b), true
		}
	}
	if m := hslColorRe.FindStringSubmatch(s); len(m) == 4 {
		h, _ := strconv.ParseFloat(m[1], 64)
		sat, _ := strconv.ParseFloat(m[2], 64)
		l, _ := strconv.ParseFloat(m[3], 64)
		r, g, b := hslToRGB(h, sat/100.0, l/100.0)
		return r, g, b, true
	}
	if m := bareHSLRe.FindStringSubmatch(s); len(m) == 4 {
		h, _ := strconv.ParseFloat(m[1], 64)
		sat, _ := strconv.ParseFloat(m[2], 64)
		l, _ := strconv.ParseFloat(m[3], 64)
		r, g, b := hslToRGB(h, sat/100.0, l/100.0)
		return r, g, b, true
	}
	if m := oklchColorRe.FindStringSubmatch(s); len(m) == 5 {
		L, _ := strconv.ParseFloat(m[1], 64)
		if m[2] == "%" {
			L /= 100.0
		}
		C, _ := strconv.ParseFloat(m[3], 64)
		H, _ := strconv.ParseFloat(m[4], 64)
		r, g, b := oklchToSRGB(L, C, H)
		return r, g, b, true
	}
	return 0, 0, 0, false
}

// NearestColorToken finds the perceptually closest semantic color token in `tokens`.
func NearestColorToken(r, g, b uint8, tokens []model.DesignColorToken) (string, bool) {
	tok, _, ok := NearestColorTokenWithDist(r, g, b, tokens)
	return tok, ok
}

// NearestColorTokenWithDist returns the closest semantic color token and its Redmean perceptual
// Euclidean distance sqrt(d) (used for safe autofix thresholding: sqrt(d) <= 25).
func NearestColorTokenWithDist(r, g, b uint8, tokens []model.DesignColorToken) (string, float64, bool) {
	bestDist := math.MaxFloat64
	best := ""
	for _, t := range tokens {
		if !t.HasRGB {
			continue
		}
		dr := float64(r) - float64(t.R)
		dg := float64(g) - float64(t.G)
		db := float64(b) - float64(t.B)
		// Redmean-weighted RGB distance (fast perceptual approximation)
		rmean := (float64(r) + float64(t.R)) / 2.0
		d := (2+rmean/256.0)*dr*dr + 4*dg*dg + (2+(255-rmean)/256.0)*db*db
		if d < bestDist {
			bestDist = d
			if t.Class != "" {
				best = t.Class
			} else {
				best = t.Name
			}
		}
	}
	if best == "" {
		return "", 0, false
	}
	return best, math.Sqrt(bestDist), true
}

// InferHueFamily maps an sRGB color (typically `--primary`) to its closest Tailwind palette hue family
// so legitimate brand colors (e.g. an indigo or emerald brand) are never flagged as slop!
func InferHueFamily(r, g, b uint8) string {
	rf, gf, bf := float64(r)/255.0, float64(g)/255.0, float64(b)/255.0
	mx := math.Max(rf, math.Max(gf, bf))
	mn := math.Min(rf, math.Min(gf, bf))
	delta := mx - mn
	if delta < 0.08 {
		return "" // neutral / achromatic
	}
	var h float64
	switch mx {
	case rf:
		h = 60 * math.Mod((gf-bf)/delta, 6)
	case gf:
		h = 60 * (((bf - rf) / delta) + 2)
	default:
		h = 60 * (((rf - gf) / delta) + 4)
	}
	if h < 0 {
		h += 360
	}
	switch {
	case h < 15 || h >= 345:
		return "red"
	case h < 38:
		return "orange"
	case h < 58:
		return "amber"
	case h < 75:
		return "yellow"
	case h < 105:
		return "lime"
	case h < 150:
		return "green"
	case h < 172:
		return "emerald"
	case h < 192:
		return "teal"
	case h < 210:
		return "cyan"
	case h < 228:
		return "sky"
	case h < 252:
		return "blue"
	case h < 270:
		return "indigo"
	case h < 290:
		return "violet"
	case h < 312:
		return "purple"
	case h < 330:
		return "fuchsia"
	default:
		return "pink"
	}
}

// NearestSpacingScale suggests the nearest standard Tailwind spacing step for a raw pixel value.
func NearestSpacingScale(px float64) string {
	steps := []struct {
		px    float64
		token string
	}{
		{0, "0"}, {2, "0.5"}, {4, "1"}, {6, "1.5"}, {8, "2"}, {10, "2.5"},
		{12, "3"}, {14, "3.5"}, {16, "4"}, {20, "5"}, {24, "6"}, {28, "7"},
		{32, "8"}, {36, "9"}, {40, "10"}, {44, "11"}, {48, "12"}, {56, "14"},
		{64, "16"}, {80, "20"}, {96, "24"},
	}
	best := steps[0]
	bestDiff := math.Abs(px - best.px)
	for _, st := range steps[1:] {
		if d := math.Abs(px - st.px); d < bestDiff {
			bestDiff = d
			best = st
		}
	}
	return fmt.Sprintf("%s (%.0fpx)", best.token, best.px)
}

// NearestRadiusScale suggests the nearest standard Tailwind border-radius utility.
func NearestRadiusScale(px float64) string {
	steps := []struct {
		px    float64
		token string
	}{
		{0, "rounded-none"}, {2, "rounded-xs"}, {4, "rounded-sm"}, {6, "rounded-md"},
		{8, "rounded-lg"}, {12, "rounded-xl"}, {16, "rounded-2xl"}, {24, "rounded-3xl"},
	}
	best := steps[0]
	bestDiff := math.Abs(px - best.px)
	for _, st := range steps[1:] {
		if d := math.Abs(px - st.px); d < bestDiff {
			bestDiff = d
			best = st
		}
	}
	return fmt.Sprintf("%s (%.0fpx)", best.token, best.px)
}

// NearestFontSizeScale suggests the nearest standard Tailwind text-* size utility.
func NearestFontSizeScale(px float64) string {
	steps := []struct {
		px    float64
		token string
	}{
		{12, "text-xs"}, {14, "text-sm"}, {16, "text-base"}, {18, "text-lg"},
		{20, "text-xl"}, {24, "text-2xl"}, {30, "text-3xl"}, {36, "text-4xl"}, {48, "text-5xl"},
	}
	best := steps[0]
	bestDiff := math.Abs(px - best.px)
	for _, st := range steps[1:] {
		if d := math.Abs(px - st.px); d < bestDiff {
			bestDiff = d
			best = st
		}
	}
	return fmt.Sprintf("%s (%.0fpx)", best.token, best.px)
}

func hslToRGB(h, s, l float64) (uint8, uint8, uint8) {
	h = math.Mod(h, 360)
	if h < 0 {
		h += 360
	}
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60.0, 2)-1))
	m := l - c/2
	var r1, g1, b1 float64
	switch {
	case h < 60:
		r1, g1, b1 = c, x, 0
	case h < 120:
		r1, g1, b1 = x, c, 0
	case h < 180:
		r1, g1, b1 = 0, c, x
	case h < 240:
		r1, g1, b1 = 0, x, c
	case h < 300:
		r1, g1, b1 = x, 0, c
	default:
		r1, g1, b1 = c, 0, x
	}
	return clampU8((r1 + m) * 255), clampU8((g1 + m) * 255), clampU8((b1 + m) * 255)
}

func oklchToSRGB(L, C, Hdeg float64) (uint8, uint8, uint8) {
	hrad := Hdeg * math.Pi / 180.0
	a := C * math.Cos(hrad)
	b := C * math.Sin(hrad)
	l_ := L + 0.3963377774*a + 0.2158037573*b
	m_ := L - 0.1055613458*a - 0.0638541728*b
	s_ := L - 0.0894841775*a - 1.2914855480*b
	l3, m3, s3 := l_*l_*l_, m_*m_*m_, s_*s_*s_
	rLin := +4.0767416621*l3 - 3.3077115913*m3 + 0.2309699292*s3
	gLin := -1.2684380046*l3 + 2.6097574011*m3 - 0.3413193965*s3
	bLin := -0.0041960863*l3 - 0.7034186147*m3 + 1.7076147010*s3
	return linToSRGBU8(rLin), linToSRGBU8(gLin), linToSRGBU8(bLin)
}

func linToSRGBU8(x float64) uint8 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 255
	}
	var s float64
	if x <= 0.0031308 {
		s = 12.92 * x
	} else {
		s = 1.055*math.Pow(x, 1.0/2.4) - 0.055
	}
	return clampU8(s * 255)
}

func clampU8(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}
