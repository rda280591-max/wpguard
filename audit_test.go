package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Credentials embedded in the target URL must be used for auth but
// never appear in the base URL or in any report.
func TestUserinfoStrippedAndUsed(t *testing.T) {
	sc, err := NewScanner("https://alice:s3cret@example.com/blog", time.Second, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sc.base, "s3cret") || strings.Contains(sc.base, "alice") {
		t.Errorf("base leaks credentials: %q", sc.base)
	}
	if sc.authUser != "alice" || sc.authPass != "s3cret" {
		t.Errorf("userinfo not used as auth: %q/%q", sc.authUser, sc.authPass)
	}
	if got := sanitizeTarget("https://alice:s3cret@example.com/blog?x=1#y"); got != "https://example.com/blog" {
		t.Errorf("sanitizeTarget = %q", got)
	}
	res := scanTarget("http://alice:s3cret@127.0.0.1:1", scanOptions{timeout: time.Second, userAgent: "x"})
	if strings.Contains(res.Target, "s3cret") {
		t.Errorf("report target leaks password: %q", res.Target)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Detail+f.URL+f.Title, "s3cret") {
			t.Errorf("finding leaks password: %+v", f)
		}
	}
}

// Basic-auth credentials must not follow a redirect to another
// host:port.
func TestAuthNotForwardedOnRedirect(t *testing.T) {
	var seenAuth string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/", http.StatusFound)
	}))
	defer first.Close()
	sc, err := NewScanner(first.URL, 5*time.Second, "x", false, "user:topsecret")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := sc.fetch("/"); err != nil {
		t.Fatal(err)
	}
	if seenAuth != "" {
		t.Errorf("Authorization forwarded to another host:port: %q", seenAuth)
	}
}

// A zero or negative timeout must not hang the scan forever.
func TestZeroTimeoutDefaults(t *testing.T) {
	sc, err := NewScanner("https://example.com", 0, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.timeout <= 0 || sc.client.Timeout <= 0 {
		t.Errorf("zero timeout not defaulted: %v / %v", sc.timeout, sc.client.Timeout)
	}
}

// Server-supplied control characters must not reach the terminal or
// the HTML report.
func TestCleanStripsControlChars(t *testing.T) {
	in := "boom \x1b[31mRED\x1b[0m \x07bell\rreturn"
	out := clean(in)
	if strings.ContainsAny(out, "\x1b\x07\r") {
		t.Errorf("clean left control chars: %q", out)
	}
	if !strings.Contains(out, "RED") {
		t.Errorf("clean removed real text: %q", out)
	}
}

func TestTruncateRunesUTF8(t *testing.T) {
	s := strings.Repeat("ی", 200)
	out := truncateRunes(s, 160)
	if len([]rune(out)) != 161 { // 160 runes + ellipsis
		t.Errorf("truncateRunes len = %d runes", len([]rune(out)))
	}
}

// WordPress in a subdirectory: checks must run under the prefix.
func TestSubdirectoryTarget(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/blog/" {
			_, _ = w.Write([]byte(`<meta name="generator" content="WordPress 6.8.1">`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL+"/blog", 5*time.Second, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range checkWPVersion(sc) {
		if strings.Contains(f.Title, "6.8.1") {
			found = true
		}
	}
	if !found {
		t.Errorf("subdirectory homepage not scanned, paths: %v", paths)
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/blog") {
			t.Errorf("request escaped the subdirectory prefix: %s", p)
		}
	}
}

// IPv6 targets: the TLS dial address must be bracketed correctly.
func TestIPv6DialAddr(t *testing.T) {
	sc, err := NewScanner("https://[::1]", time.Second, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.dialAddr != "[::1]:443" || sc.host != "::1" {
		t.Errorf("dialAddr=%q host=%q, want [::1]:443 / ::1", sc.dialAddr, sc.host)
	}
	sc, err = NewScanner("https://[2001:db8::1]:8443", time.Second, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.dialAddr != "[2001:db8::1]:8443" {
		t.Errorf("dialAddr=%q", sc.dialAddr)
	}
}

func TestBadPortRejected(t *testing.T) {
	if _, err := NewScanner("http://127.0.0.1:99999", time.Second, "x", false, ""); err == nil {
		t.Error("port 99999 should be rejected")
	}
	if _, err := NewScanner("http://127.0.0.1:0", time.Second, "x", false, ""); err == nil {
		t.Error("port 0 should be rejected")
	}
}

// List files from Windows editors: BOM, CRLF and duplicates.
func TestCollectTargetsBOMAndDupes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "urls.txt")
	content := "\ufeffhttps://a.example.com\r\nhttps://a.example.com\r\nhttps://b.example.com\r\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := collectTargets("", p)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0] != "https://a.example.com" {
		t.Errorf("targets = %v", targets)
	}
}

// HTML report: owner-only permissions, escaped markup, no controls.
func TestHTMLReportPermissionsAndCleaning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	if err := os.WriteFile(path, []byte("old"), 0o666); err != nil {
		t.Fatal(err)
	}
	results := []TargetResult{{
		Target: "https://example.com",
		Findings: []Finding{
			{Check: "x", Severity: SevHigh, Title: "<script>alert(1)</script> \x1b[31mred", Detail: "d"},
		},
	}}
	if err := writeHTMLReport(path, results, time.Second); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("report permissions = %o, want 600", fi.Mode().Perm())
	}
	body, _ := os.ReadFile(path)
	if strings.Contains(string(body), "<script>alert(1)</script>") {
		t.Error("HTML report contains unescaped script")
	}
	if strings.Contains(string(body), "\x1b") {
		t.Error("HTML report contains terminal escapes")
	}
	// A directory as the output path must error, not truncate anything.
	if err := writeHTMLReport(t.TempDir(), results, time.Second); err == nil {
		t.Error("writing report over a directory should fail")
	}
}

func TestNormalizeSchemeRelative(t *testing.T) {
	if got := normalizeTarget("//example.com"); got != "https://example.com" {
		t.Errorf("normalizeTarget(//example.com) = %q", got)
	}
}

func TestWorstSeverityUnknownIgnored(t *testing.T) {
	if got := worstSeverity([]Finding{{Severity: "BOGUS"}, {Severity: SevLow}}); got != SevLow {
		t.Errorf("worstSeverity = %q, want LOW", got)
	}
}

func FuzzTargetParsing(f *testing.F) {
	for _, seed := range []string{
		"example.com", "https://user:pass@example.com/blog?x=1",
		"//example.com", "https://[::1]:8443", "http://127.0.0.1:99999",
		"", "://", "https://exa mple.com", "\x1b[31mhttps://example.com",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		normalized := normalizeTarget(in)
		if got := sanitizeTarget(normalized); got != "" {
			if u, err := url.Parse(got); err == nil && u.User != nil {
				t.Errorf("sanitizeTarget kept userinfo: %q", got)
			}
		}
		// Must never panic, whatever the input.
		_, _ = NewScanner(normalized, time.Second, "x", false, "")
		_ = clean(in)
		_ = truncateRunes(in, 10)
		_ = compareVersions(in, "1.2.3")
		_ = redactSecret(in)
	})
}
