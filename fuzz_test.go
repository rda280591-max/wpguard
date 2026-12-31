package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

func FuzzNormalizeSanitize(f *testing.F) {
	for _, seed := range []string{
		"example.com", "https://user:pass@example.com/blog?x=1", "//evil.example.com",
		"http://127.0.0.1:99999/", "https://[::1]/", "exa mple.com", "", "q",
		"https://example.com/%0a%0d", "ftp://example.com", "example.com:8080/a b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		n := normalizeTarget(in)
		s := sanitizeTarget(n)
		if su, err := url.Parse(s); err == nil && su.User != nil {
			t.Fatalf("sanitizeTarget leaked credentials: %q -> %q", in, s)
		}
		// Only construct scanners for literal/local hosts so the
		// fuzzer never does real DNS lookups.
		if u, err := url.Parse(n); err == nil {
			host := u.Hostname()
			if host == "localhost" || strings.Contains(host, ":") ||
				(len(host) > 0 && host[0] >= '0' && host[0] <= '9') {
				if sc, err := NewScanner(n, time.Second, in, false, in); err == nil {
					if bu, err := url.Parse(sc.base); err == nil && bu.User != nil {
						t.Fatalf("base URL contains userinfo: %q", sc.base)
					}
				}
			}
		}
	})
}

func FuzzSanitizeFinding(f *testing.F) {
	f.Add("title\n[CRITICAL] fake", "https://user:pass@example.com/", "\x1b[31mred\u202e")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, title, urlStr, evidence string) {
		out := sanitizeFinding(Finding{
			Check: title, Severity: title, Title: title, Detail: title,
			Remediation: title, URL: urlStr, Evidence: evidence,
			References: []string{urlStr, title, urlStr, title, urlStr, title},
		})
		for _, field := range []string{out.Check, out.Title, out.Detail, out.URL, out.Evidence} {
			for _, r := range field {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					t.Fatalf("control/format rune %q survived in %q", r, field)
				}
			}
			if userinfoRe.MatchString(field) {
				t.Fatalf("userinfo survived in %q", field)
			}
		}
		if len([]rune(out.Evidence)) > 301 || len([]rune(out.Title)) > 301 {
			t.Fatal("field caps not enforced")
		}
		if len(out.References) > 5 {
			t.Fatal("reference cap not enforced")
		}
	})
}

func FuzzCompareVersions(f *testing.F) {
	f.Add("1.2.3", "1.2.4")
	f.Add("6.8", "6.8.1")
	f.Add("1.0-beta", "1.0")
	f.Add("99999999999999999999.1", "2.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		ab, ba := compareVersions(a, b), compareVersions(b, a)
		if ab != -ba {
			t.Fatalf("compareVersions not antisymmetric: %q vs %q = %d/%d", a, b, ab, ba)
		}
		if compareVersions(a, a) != 0 {
			t.Fatalf("compareVersions(%q,%q) != 0", a, a)
		}
	})
}

func FuzzExtractors(f *testing.F) {
	f.Add(`<meta name="generator" content="WordPress 6.8.1">`)
	f.Add("session=abc; Secure; HttpOnly")
	f.Add("https://example.com/author/admin/page/2/")
	f.Add(`[{"slug":"admin"}]`)
	f.Add("max-age=31536000; includeSubDomains")
	f.Fuzz(func(t *testing.T, in string) {
		_ = wpVersionFromGenerator(in)
		_ = wpVersionFromFeed(in)
		_ = wpVersionFromReadme(in)
		_, _ = parseCookieFlags(in)
		_ = authorSlug(in)
		_ = restUsersExposed(in)
		_ = hstsValueFindings(in, "https://example.com")
		_ = redactSecret(in)
		_ = clean(in)
		_ = truncateRunes(in, 10)
	})
}

var fuzzAPIsOnce sync.Once

func fuzzAPIs() {
	fuzzAPIsOnce.Do(func() {
		stable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"6.8.1":"insecure"}`)
		}))
		wpStableCheckURL = stable.URL
		vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			key := parts[len(parts)-1]
			if parts[0] == "wordpresses" {
				key = strings.ReplaceAll(key, " ", ".")
			}
			fmt.Fprintf(w, `{%q:{"latest_version":"9.9","vulnerabilities":[{"title":"t","fixed_in":"9.9","references":{}}]}}`, key)
		}))
		wpScanAPIBase = vuln.URL + "/"
	})
}

// FuzzChecksAgainstBody throws arbitrary bodies, statuses and
// headers at every check through a local server.
func FuzzChecksAgainstBody(f *testing.F) {
	f.Add([]byte(vulnHomepage), uint8(0), "nginx/1.24")
	f.Add([]byte(`{"data":{"__schema":{"queryType":{"name":"x"}}}}`), uint8(0), "")
	f.Add([]byte("PHP Warning: x in /var/www/a.php"), uint8(1), "Apache/2.4")
	f.Add([]byte(""), uint8(2), "")
	fuzzAPIs()
	f.Fuzz(func(t *testing.T, body []byte, statusIdx uint8, serverHdr string) {
		if len(body) > 200_000 {
			body = body[:200_000]
		}
		// Header values must be printable ASCII for the test server.
		serverHdr = strings.Map(func(r rune) rune {
			if r < 0x20 || r > 0x7e {
				return -1
			}
			return r
		}, serverHdr)
		if len(serverHdr) > 200 {
			serverHdr = serverHdr[:200]
		}
		statuses := []int{200, 404, 500, 403}
		status := statuses[int(statusIdx)%len(statuses)]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if serverHdr != "" {
				w.Header().Set("Server", serverHdr)
				w.Header().Set("X-Powered-By", serverHdr)
				w.Header().Set("Set-Cookie", "a=b; "+serverHdr)
				w.Header().Set("Access-Control-Allow-Origin", serverHdr)
				w.Header().Set("Allow", serverHdr)
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
			if strings.HasPrefix(string(body), "{") {
				w.Header().Set("Content-Type", "application/json")
			}
			w.WriteHeader(status)
			w.Write(body)
		}))
		defer srv.Close()
		sc, err := NewScanner(srv.URL, 2*time.Second, "fuzz", false, "")
		if err != nil {
			t.Fatal(err)
		}
		sc.wpscanKey = "tok"
		for _, c := range allChecks {
			findings := runCheck(c, sc)
			for _, finding := range sanitizeFindings(findings) {
				if finding.Check == "internal" {
					t.Fatalf("check %s panicked on body %q status %d", c.Name, body, status)
				}
			}
		}
	})
}

func FuzzListFile(f *testing.F) {
	f.Add("example.com\n# comment\nhttps://example.org\n")
	f.Add("\ufeffexample.com\r\nexample.com\r\n")
	f.Add(strings.Repeat("example.com\n", 50))
	f.Fuzz(func(t *testing.T, content string) {
		if len(content) > 100_000 {
			content = content[:100_000]
		}
		tmp, err := os.CreateTemp("", "wpguard-fuzz-*.txt")
		if err != nil {
			t.Fatal(err)
		}
		path := tmp.Name()
		defer os.Remove(path)
		if _, err := tmp.WriteString(content); err != nil {
			t.Fatal(err)
		}
		tmp.Close()
		targets, err := collectTargets("", path)
		if err == nil && len(targets) > 1000 {
			t.Fatalf("list cap not enforced: %d", len(targets))
		}
	})
}
