package canonical

import (
	"strconv"
	"strings"
)

// number reads the number at p.pos by the RFC 8259 grammar and appends its
// canonical text.
func (p *parser) number(dst []byte) ([]byte, error) {
	start := p.pos
	if p.peek() == '-' {
		p.pos++
	}
	switch c := p.peek(); {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		p.digits()
	default:
		return nil, p.syntax()
	}
	if p.peek() == '.' {
		p.pos++
		if !p.digits() {
			return nil, p.syntax()
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		p.pos++
		if c := p.peek(); c == '+' || c == '-' {
			p.pos++
		}
		if !p.digits() {
			return nil, p.syntax()
		}
	}
	if p.inexactNumbers {
		return append(dst, '0'), nil
	}
	text, err := canonicalNumber(string(p.src[start:p.pos]))
	if err != nil {
		return nil, err
	}
	return append(dst, text...), nil
}

func (p *parser) digits() bool {
	start := p.pos
	for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
		p.pos++
	}
	return p.pos > start
}

// canonicalNumber refuses a number whose canonical text names a different
// value: two different numbers must never share a hash (P-1).
func canonicalNumber(text string) (string, error) {
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return "", ErrNumberNotExact
	}
	canon := formatDouble(f)
	want, ok := decimalOf(text)
	if got, _ := decimalOf(canon); !ok || got != want {
		return "", ErrNumberNotExact
	}
	return canon, nil
}

// formatDouble prints f as ECMAScript's Number-to-string does, which is
// what RFC 8785 requires. f is finite.
func formatDouble(f float64) string {
	if f == 0 {
		return "0"
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	mantissa, exponent, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	e, _ := strconv.Atoi(exponent)
	k, n := len(digits), e+1
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	if k > 1 {
		digits = digits[:1] + "." + digits[1:]
	}
	if e < 0 {
		return sign + digits + "e-" + strconv.Itoa(-e)
	}
	return sign + digits + "e+" + strconv.Itoa(e)
}

// decimal is a number as digits × 10^exponent, with no leading or trailing
// zeros in digits, so that equal values compare equal with ==. Zero is the
// zero value.
type decimal struct {
	negative bool
	digits   string
	exponent int
}

const maxExponentDigits = 9

// decimalOf reads text that matches the JSON number grammar. It reports
// false for a non-zero number whose exponent has more than
// maxExponentDigits digits.
func decimalOf(text string) (decimal, bool) {
	negative := strings.HasPrefix(text, "-")
	text = strings.TrimPrefix(text, "-")
	mantissa, exponentText, _ := strings.Cut(strings.ToLower(text), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")

	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return decimal{}, true
	}
	trimmed := strings.TrimRight(digits, "0")
	exponent := len(digits) - len(trimmed) - len(fraction)

	if exponentText != "" {
		unsigned := strings.TrimLeft(strings.TrimLeft(exponentText, "+-"), "0")
		if len(unsigned) > maxExponentDigits {
			return decimal{}, false
		}
		e, _ := strconv.Atoi(exponentText)
		exponent += e
	}
	return decimal{negative, trimmed, exponent}, true
}
