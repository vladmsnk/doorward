package canonical

import (
	"math"
	"strconv"
	"strings"
)

// parseExact returns the double for a JSON number text and whether the
// text's decimal value equals the value of the double's canonical text.
func parseExact(text string) (float64, bool) {
	t, ok := decimalOf(text)
	if ok && t.zero {
		return 0, true
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || !ok || math.IsInf(f, 0) {
		return 0, false
	}
	c, ok := decimalOf(formatNumber(f))
	return f, ok && c == t
}

type decimal struct {
	zero   bool
	neg    bool
	digits string
	exp    int
}

func decimalOf(text string) (decimal, bool) {
	var d decimal
	if strings.HasPrefix(text, "-") {
		d.neg = true
		text = text[1:]
	}
	mantissa, expText, hasExp := strings.Cut(strings.ToLower(text), "e")
	intPart, frac, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(intPart+frac, "0")
	if digits == "" {
		return decimal{zero: true}, true
	}
	exp := -len(frac)
	if hasExp {
		neg := strings.HasPrefix(expText, "-")
		expText = strings.TrimLeft(strings.TrimLeft(expText, "+-"), "0")
		if len(expText) > 9 {
			return d, false
		}
		e := 0
		if expText != "" {
			e, _ = strconv.Atoi(expText)
		}
		if neg {
			e = -e
		}
		exp += e
	}
	trimmed := strings.TrimRight(digits, "0")
	exp += len(digits) - len(trimmed)
	d.digits, d.exp = trimmed, exp
	return d, true
}

// formatNumber writes f as ECMAScript's Number::toString does (RFC 8785
// section 3.2.2.3). f must be finite.
func formatNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if f < 0 {
		return "-" + formatNumber(-f)
	}
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expText, _ := strings.Cut(sci, "e")
	digits := strings.Replace(mant, ".", "", 1)
	e, _ := strconv.Atoi(expText)
	k, n := len(digits), e+1
	switch {
	case k <= n && n <= 21:
		return digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return "0." + strings.Repeat("0", -n) + digits
	}
	sign := "+"
	if n-1 < 0 {
		sign = "-"
	}
	exp := strconv.Itoa(abs(n - 1))
	if k == 1 {
		return digits + "e" + sign + exp
	}
	return digits[:1] + "." + digits[1:] + "e" + sign + exp
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
