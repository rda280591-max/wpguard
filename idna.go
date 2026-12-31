package main

import "strings"

// Minimal IDNA support: convert a Unicode hostname (e.g. a Persian
// domain) to its punycode form so the HTTP client and TLS stack
// accept it. This is the RFC 3492 encoding only; it lowercases
// labels first but does no other nameprep mapping, which covers
// ordinary Persian/Arabic and Latin-1 domains. Already-ASCII hosts,
// IP addresses and existing xn-- labels pass through unchanged.

func toASCIIHost(host string) string {
	if host == "" || isASCII(host) {
		return host
	}
	labels := strings.Split(host, ".")
	for i, label := range labels {
		label = strings.ToLower(label)
		if isASCII(label) {
			labels[i] = label
			continue
		}
		labels[i] = "xn--" + punycodeEncode(label)
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// punycodeEncode is the RFC 3492 bootstring encoding with the
// IDNA parameters (base 36, tmin 1, tmax 26, skew 38, damp 700,
// initial bias 72, initial n 128, delimiter '-').
func punycodeEncode(s string) string {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)
	runes := []rune(s)
	var out []byte
	for _, r := range runes {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	handled := basic
	if basic > 0 {
		out = append(out, '-')
	}
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	encodeDigit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	n := initialN
	delta := 0
	bias := initialBias
	for handled < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (handled + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			} else if int(r) == n {
				q := delta
				for k := base; ; k += base {
					var t int
					switch {
					case k <= bias:
						t = tmin
					case k >= bias+tmax:
						t = tmax
					default:
						t = k - bias
					}
					if q < t {
						break
					}
					out = append(out, encodeDigit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, encodeDigit(q))
				bias = adapt(delta, handled+1, handled == basic)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return string(out)
}
