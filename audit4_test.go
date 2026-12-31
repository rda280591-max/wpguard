package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAudit4Punycode(t *testing.T) {
	cases := map[string]string{
		"bücher.de":        "xn--bcher-kva.de",
		"ایران.ir":         "xn--mgba3a4f16a.ir",
		"مثال.com":         "xn--mgbh0fb.com",
		"example.com":      "example.com",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
		"sub.ایران.ir":     "sub.xn--mgba3a4f16a.ir",
	}
	for in, want := range cases {
		if got := toASCIIHost(in); got != want {
			t.Errorf("toASCIIHost(%q) = %q, want %q", in, got, want)
		}
	}
	sc, err := NewScanner("https://ایران.ir:8443/blog", time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.host != "xn--mgba3a4f16a.ir" || sc.base != "https://xn--mgba3a4f16a.ir:8443/blog" {
		t.Errorf("unicode target not converted: host=%q base=%q", sc.host, sc.base)
	}
	if sc.dialAddr != "xn--mgba3a4f16a.ir:8443" {
		t.Errorf("dialAddr = %q", sc.dialAddr)
	}
}

func TestAudit4WAFBlocksSensitivePathsOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html>home</html>")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html>Attention Required! Cloudflare captcha security check</html>")
	}))
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 2 * time.Second, userAgent: "wpguard/test"})
	if !strings.Contains(titles(res.Findings), "partially blocked") {
		t.Errorf("expected partially-blocked finding, got %s", titles(res.Findings))
	}
}

func TestAudit4Plain403OnSensitiveFilesIsNotBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html>home</html>")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "Forbidden")
	}))
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 2 * time.Second, userAgent: "wpguard/test"})
	if strings.Contains(titles(res.Findings), "partially blocked") {
		t.Errorf("plain 403 hardening must not be reported as WAF block: %s", titles(res.Findings))
	}
}

func TestAudit4SecretInJavaScript(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<html><script src="/wp-content/themes/x/app.js?ver=1"></script>`+
			`<script src="https://cdn.other.example/lib.js"></script></html>`)
	})
	mux.HandleFunc("/wp-content/themes/x/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `var cfg = {api_key: "sk-live-1234567890abcdef"};`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 2*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkSecretsInSource(sc))
	if !strings.Contains(got, "app.js") {
		t.Errorf("secret in same-host JS not found: %s", got)
	}
	if strings.Contains(got, "cdn.other") {
		t.Errorf("external script must never be fetched: %s", got)
	}
}

func TestAudit4LoginPageHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		fmt.Fprint(w, "<html>home</html>")
	})
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form id="loginform"><input name="log"></form>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 2*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkSecurityHeaders(sc))
	if !strings.Contains(got, "Login page can be framed") {
		t.Errorf("framable login page not flagged: %s", got)
	}
}

func TestAudit4DuplicateHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Frame-Options", "DENY")
		w.Header().Add("X-Frame-Options", "SAMEORIGIN")
		fmt.Fprint(w, "<html>home</html>")
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 2*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkSecurityHeaders(sc))
	if !strings.Contains(got, "Duplicate X-Frame-Options") {
		t.Errorf("conflicting duplicate headers not flagged: %s", got)
	}
}

func TestAudit4ManyCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 200; i++ {
			w.Header().Add("Set-Cookie", fmt.Sprintf("c%d=v; Path=/", i))
		}
		fmt.Fprint(w, "<html>home</html>")
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 2*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkCookies(sc) {
		if len(f.Title) > 300 {
			t.Errorf("cookie finding title flooded: %d chars", len(f.Title))
		}
	}
}

func TestAudit4IPv6Target(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>home</html>")
	})}
	go srv.Serve(ln)
	defer srv.Close()
	res := scanTarget("http://"+ln.Addr().String(), scanOptions{timeout: 2 * time.Second, userAgent: "test"})
	if strings.Contains(titles(res.Findings), "unreachable") || strings.Contains(titles(res.Findings), "Invalid") {
		t.Errorf("IPv6 target failed: %s", titles(res.Findings))
	}
}

func TestAudit4BrokenChunkedResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf)
				// Invalid chunk size, then hang up mid-response.
				fmt.Fprint(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nhello")
			}(conn)
		}
	}()
	done := make(chan TargetResult, 1)
	go func() {
		done <- scanTarget("http://"+ln.Addr().String(), scanOptions{timeout: 2 * time.Second, userAgent: "test"})
	}()
	select {
	case res := <-done:
		if len(res.Findings) == 0 {
			t.Error("broken chunked response produced no findings at all")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("scan hung on broken chunked response")
	}
}

func TestAudit4AliasRedirectToCanonical(t *testing.T) {
	canonical := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		fmt.Fprint(w, "<html>home</html>")
	}))
	defer canonical.Close()
	alias := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, canonical.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer alias.Close()
	sc, err := NewScanner(alias.URL, 2*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkSecurityHeaders(sc))
	if strings.Contains(got, "Missing header: X-Frame-Options") {
		t.Errorf("headers must be judged on the canonical host after alias redirect: %s", got)
	}
}
