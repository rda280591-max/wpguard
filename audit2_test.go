package main

import (
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAPIs points the wordpress.org and WPScan lookups at local fakes
// and restores the real endpoints afterwards.
func fakeAPIs(t *testing.T) {
	t.Helper()
	stable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"6.8.1":"insecure","6.9":"latest"}`)
	}))
	t.Cleanup(stable.Close)
	oldStable := wpStableCheckURL
	wpStableCheckURL = stable.URL
	t.Cleanup(func() { wpStableCheckURL = oldStable })

	vuln := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		key := parts[len(parts)-1]
		if parts[0] == "wordpresses" {
			key = strings.ReplaceAll(key, " ", ".")
		}
		fmt.Fprintf(w, `{%q:{"latest_version":"9.9","vulnerabilities":[{"title":"Test vuln","fixed_in":"9.9","references":{"cve":["2026-0001"],"url":[]}}]}}`, key)
	}))
	t.Cleanup(vuln.Close)
	oldBase := wpScanAPIBase
	wpScanAPIBase = vuln.URL + "/"
	t.Cleanup(func() { wpScanAPIBase = oldBase })
}

const vulnHomepage = `<html><head>
<meta name="generator" content="WordPress 6.8.1">
<link rel="stylesheet" href="/wp-includes/css/style.css?ver=6.8.1">
<script src="/wp-content/plugins/akismet/akismet.js?ver=5.0"></script>
<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">
</head><body>
key AKIAFAKEFAKEFAKEFAKE internal 192.168.1.50 mail admin@example.com
PHP Warning: something in /var/www/html/index.php on line 3
</body></html>`

func vulnerableWP(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "TRACE" {
			fmt.Fprint(w, "TRACE / HTTP/1.1")
			return
		}
		if r.Method == "OPTIONS" {
			w.Header().Set("Allow", "GET, POST, PUT, DELETE")
			return
		}
		if r.URL.Query().Get("author") == "1" {
			http.Redirect(w, r, "/author/admin/", http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.Header().Set("Set-Cookie", "session=abc; Path=/")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		fmt.Fprint(w, vulnHomepage)
	})
	pages := map[string]string{
		"/author/admin/":                         "admin archive",
		"/readme.html":                           "<h1>WordPress</h1> Version 6.8.1",
		"/feed/":                                 `<rss><channel><generator>https://wordpress.org/?v=6.8.1</generator></channel></rss>`,
		"/.env":                                  "DB_PASSWORD=secret\nAPP_KEY=base64:x",
		"/wp-config.php.bak":                     "<?php define('DB_NAME','wp');",
		"/.git/HEAD":                             "ref: refs/heads/main",
		"/wp-content/debug.log":                  "[01-Jan-2026 00:00:00 UTC] PHP Warning: x in /var/www/a.php on line 1",
		"/license.txt":                           "WordPress is free software",
		"/wp-content/uploads/":                   "<html><head><title>Index of /wp-content/uploads</title></head>",
		"/wp-json/wp/v2/users":                   `[{"id":1,"slug":"admin"}]`,
		"/xmlrpc.php":                            "XML-RPC server accepts POST requests only.",
		"/robots.txt":                            "User-agent: *\nDisallow: /wp-admin/\n",
		"/wp-content/plugins/akismet/readme.txt": "=== Akismet ===\nStable tag: 5.0\n",
		"/wp-content/themes/twentytwentyfour/style.css": "/*\nTheme Name: TT4\nVersion: 1.0\n*/",
		"/wp-admin/install.php":                         `<form><input name="weblog_title"><input name="admin_email"></form>`,
		"/wp-admin/setup-config.php":                    `<h1>Setup Configuration File</h1><input name="dbname"><input name="uname">`,
		"/error_log":                                    "[01-Jan-2026 00:00:00 UTC] PHP Fatal error: boom in /var/www/a.php on line 9",
		"/installer.php":                                "Duplicator Installer archive.zip",
		"/dump.sql":                                     "CREATE TABLE wp_users (id int);",
		"/composer.lock":                                `{"packages":[]}`,
		"/.htaccess":                                    "RewriteEngine On",
		"/graphql":                                      `{"data":{"__schema":{"queryType":{"name":"Root"}}}}`,
		"/server-status":                                "Apache Server Status for localhost",
		"/phpmyadmin/":                                  "<title>phpMyAdmin</title><input name=\"pma_username\">",
		"/wp-cron.php":                                  "",
		"/wp-sitemap.xml":                               "<urlset><url><loc>http://example.com/author/admin/</loc></url></urlset>",
	}
	for path, body := range pages {
		body := body
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(body, "{") {
				w.Header().Set("Content-Type", "application/json")
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			fmt.Fprint(w, body)
		})
	}
	mux.HandleFunc("/backup.zip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		fmt.Fprint(w, "PK\x03\x04")
	})
	mux.HandleFunc("/wp-json/", func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, `{"namespaces":["wp/v2"],"routes":{}}`)
	})
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		if dest := r.URL.Query().Get("redirect_to"); dest != "" {
			w.Header().Set("Location", dest)
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Query().Get("action") == "register" {
			fmt.Fprint(w, `<form id="registerform"><input name="user_login"><input name="user_email"></form>`)
			return
		}
		fmt.Fprint(w, `<form id="loginform"><input name="log"><input name="pwd" type="password"></form>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestAllChecksFireOnVulnerableWP(t *testing.T) {
	fakeAPIs(t)
	srv := vulnerableWP(t)
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test", wpscanKey: "tok"})
	got := map[string]bool{}
	for _, f := range res.Findings {
		got[f.Check] = true
	}
	for _, c := range allChecks {
		if !got[c.Name] {
			t.Errorf("check %s did not fire on the vulnerable fixture", c.Name)
		}
	}
}

func TestHardenedWPIsQuiet(t *testing.T) {
	fakeAPIs(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=()")
		h.Set("Server", "nginx")
		h.Set("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
		h.Set("Access-Control-Allow-Origin", "https://example.com")
		if r.Method == "TRACE" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method == "OPTIONS" {
			h.Set("Allow", "GET, POST, HEAD")
			return
		}
		if r.URL.Path != "/" {
			if r.URL.Path == "/wp-login.php" && r.URL.Query().Get("redirect_to") != "" {
				h.Set("Location", "/wp-login.php")
				w.WriteHeader(http.StatusFound)
				return
			}
			if r.URL.Path == "/wp-sitemap.xml" {
				fmt.Fprint(w, "<urlset><url><loc>https://example.com/about/</loc></url></urlset>")
				return
			}
			if r.URL.Path == "/robots.txt" {
				fmt.Fprint(w, "User-agent: *\nDisallow: /private/\n")
				return
			}
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><body>hello</body></html>")
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test", insecure: true, wpscanKey: "tok"})
	for _, f := range res.Findings {
		if f.Check != "tls" {
			t.Errorf("hardened fixture: unexpected finding %s: %s", f.Check, f.Title)
		}
	}
	if len(res.Findings) == 0 {
		t.Error("expected at least the self-signed TLS findings")
	}
}

// serveBody returns a scanner against a server that answers every
// path with the same status/body/headers.
func serveBody(t *testing.T, status int, headers map[string]string, body string) *Scanner {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	sc, err := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestFalsePositiveGuards(t *testing.T) {
	cases := []struct {
		name  string
		check func(*Scanner) []Finding
		body  string
	}{
		{"readme generic version", checkWPVersion, "<h1>My App</h1> Version 1.2.3"},
		{"debug.log soft404", checkExposedFiles, "<html><body>welcome to our WordPress site</body></html>"},
		{"wp-json name only", checkWPJSONInfo, `{"name":"something"}`},
		{"graphql data html", checkGraphQL, `<html>{"data":{}}</html>`},
		{"composer name only", checkConfigFiles, `{"name":"vendor/pkg"}`},
		{"installer article", checkBackupArtifacts, "<article>How to use Duplicator</article>"},
		{"install one marker", checkInstallLeftover, `<input name="weblog_title">`},
		{"login one marker", checkLoginExposure, `<div id="loginform">docs</div>`},
		{"dir listing article", checkDirectoryListing, "<article>Index of / explained</article>"},
		{"robots comment", checkRobots, "# we moved wp-admin last year\nUser-agent: *"},
		{"sitemap author text", checkSitemapLeaks, "<urlset><!-- /author/ --></urlset>"},
		{"rest users error", checkUserEnumeration, `{"code":"rest_no_route","message":"no slug here"}`},
		{"php error article", checkPHPErrors, "<article>Fixing PHP Warning messages</article>"},
		{"error log article", checkErrorLogs, "<article>PHP Fatal error explained</article>"},
		{"phpmyadmin article", checkServerStatus, "<article>phpMyAdmin tutorial</article>"},
	}
	for _, c := range cases {
		sc := serveBody(t, 200, nil, c.body)
		if got := c.check(sc); len(got) > 0 {
			t.Errorf("%s: false positive: %+v", c.name, got)
		}
	}
}

func TestHeaderValueChecks(t *testing.T) {
	// HSTS without max-age, and with an overflowing max-age.
	for _, hsts := range []string{"includeSubDomains", "max-age=99999999999999999999; includeSubDomains", "max-age=abc; includeSubDomains"} {
		if got := hstsValueFindings(hsts, "https://example.com"); len(got) == 0 {
			t.Errorf("HSTS %q: expected a finding", hsts)
		}
	}
	// CSP frame-ancestors replaces X-Frame-Options; invalid values count as missing.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "sniff-please")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=()")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, f := range checkSecurityHeaders(sc) {
		titles = append(titles, f.Title)
	}
	joined := strings.Join(titles, " | ")
	if strings.Contains(joined, "X-Frame-Options") {
		t.Errorf("frame-ancestors should satisfy framing protection: %s", joined)
	}
	if !strings.Contains(joined, "X-Content-Type-Options") {
		t.Errorf("invalid X-Content-Type-Options value should be flagged: %s", joined)
	}
}

func TestCleanStripsControlsAndBidi(t *testing.T) {
	in := "ok\n[CRITICAL] fake\rline\ttab\u202eevil\u200bzero\x1b[31mred"
	out := clean(in)
	for _, bad := range []string{"\n", "\r", "\t", "\u202e", "\u200b", "\x1b"} {
		if strings.Contains(out, bad) {
			t.Errorf("clean kept %q in %q", bad, out)
		}
	}
}

func TestRedirectUserinfoStripped(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landing" {
			fmt.Fprint(w, "landed")
			return
		}
		host := strings.TrimPrefix(srv.URL, "http://")
		http.Redirect(w, r, "http://user:s3cretpass@"+host+"/landing", http.StatusFound)
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, finalURL, err := sc.fetch("/")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(finalURL, "s3cretpass") || strings.Contains(finalURL, "user:") {
		t.Errorf("finalURL leaks credentials: %s", finalURL)
	}
}

func TestOpenRedirectHostMustMatch(t *testing.T) {
	// Location points at evil.example.com as userinfo, real host is local.
	sc := serveBody(t, 200, nil, "ok")
	_ = sc
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example.com@127.0.0.1/")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	sc2, _ := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	if got := checkOpenRedirect(sc2); len(got) > 0 {
		t.Errorf("userinfo trick should not count as open redirect: %+v", got)
	}
}

func TestSoft404RedirectHomeSuppressed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		fmt.Fprint(w, "<html>WordPress Version 6.8.1 DB_NAME CREATE TABLE</html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test"})
	for _, f := range res.Findings {
		if f.Check == "exposed-files" || strings.Contains(f.Title, "readme") {
			t.Errorf("soft-404 redirect home produced finding: %s", f.Title)
		}
	}
}

func TestSoft404IdenticalBodySuppressed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>DB_PASSWORD=x CREATE TABLE wp_users</html>")
	}))
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test"})
	for _, f := range res.Findings {
		if f.Check == "exposed-files" || f.Check == "backup-artifacts" {
			t.Errorf("identical soft-404 body produced finding: %s", f.Title)
		}
	}
}

func TestAuthorSlugParsing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("author") == "1" {
			http.Redirect(w, r, "/author/admin/page/2/", http.StatusMovedPermanently)
			return
		}
		fmt.Fprint(w, "archive")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	got := checkUserEnumeration(sc)
	if len(got) == 0 || !strings.Contains(got[0].Title, ": admin") || got[0].Severity != SevMedium {
		t.Errorf("expected admin enumeration at MEDIUM, got %+v", got)
	}
}

func TestCompareVersionsHuge(t *testing.T) {
	if compareVersions("1.99999999999999999999", "1.2") <= 0 {
		t.Error("huge version segment compared wrong")
	}
	if compareVersions("2.0", "10.0") >= 0 {
		t.Error("2.0 should be < 10.0")
	}
}

func TestGzipAndCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/html; charset=windows-1256")
		gz := gzip.NewWriter(w)
		gz.Write([]byte("<meta name=\"generator\" content=\"WordPress 6.8.1\"> \xc7\xe1\xd3\xe1\xc7\xe3"))
		gz.Close()
	}))
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	if got := checkWPVersion(sc); len(got) == 0 {
		t.Error("gzip homepage generator not detected")
	}
	// Invalid UTF-8 in findings must still marshal to valid JSON.
	res := []TargetResult{{Target: srv.URL, Findings: []Finding{{Check: "x", Severity: SevLow, Title: "t \xc7\xe1", Evidence: "\xff\xfe"}}}}
	data, err := json.Marshal(res)
	if err != nil || !json.Valid(data) {
		t.Errorf("JSON marshal of invalid UTF-8 failed: %v", err)
	}
}

func TestSlowAndInfiniteAndDisconnect(t *testing.T) {
	// Infinite body: fetch must stop at the cap, fast.
	inf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := strings.Repeat("A", 64*1024)
		for {
			if _, err := fmt.Fprint(w, chunk); err != nil {
				return
			}
		}
	}))
	defer inf.Close()
	sc, _ := NewScanner(inf.URL, 5*time.Second, "test", false, "")
	start := time.Now()
	_, _, body, _, err := sc.fetch("/")
	if err != nil || len(body) > maxBody || time.Since(start) > 3*time.Second {
		t.Errorf("infinite body: len=%d err=%v took=%s", len(body), err, time.Since(start))
	}
	// Slow drip: client timeout must bound it.
	drip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for i := 0; i < 30; i++ {
			fmt.Fprint(w, "x")
			fl.Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer drip.Close()
	sc2, _ := NewScanner(drip.URL, 1*time.Second, "test", false, "")
	start = time.Now()
	sc2.fetch("/")
	if time.Since(start) > 3*time.Second {
		t.Errorf("slow drip not bounded by timeout: %s", time.Since(start))
	}
	// Disconnect mid-body: error, no panic.
	disc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, buf, _ := hj.Hijack()
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\npartial")
		buf.Flush()
		conn.Close()
	}))
	defer disc.Close()
	sc3, _ := NewScanner(disc.URL, 5*time.Second, "test", false, "")
	sc3.fetch("/") // must not panic or hang
}

func TestPanicInCheckRecovered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	old := allChecks
	allChecks = append([]Check{{Name: "boom", Run: func(s *Scanner) []Finding { panic("kaboom") }}}, old...)
	defer func() { allChecks = old }()
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test"})
	found := false
	for _, f := range res.Findings {
		if f.Check == "internal" {
			found = true
		}
	}
	if !found {
		t.Error("panicking check should become an internal finding, not crash")
	}
}

func TestTLSFailureStillReportsTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	// No -insecure: homepage fetch fails cert verification, but the
	// TLS check must still run and explain why.
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "test"})
	checks := map[string]bool{}
	for _, f := range res.Findings {
		checks[f.Check] = true
	}
	if !checks["connectivity"] || !checks["tls"] {
		t.Errorf("expected connectivity+tls findings, got %+v", res.Findings)
	}
}

func makeCert(t *testing.T, notBefore, notAfter time.Time, dns []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    notBefore, NotAfter: notAfter,
		DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func tlsServerWithCert(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestTLSCertStates(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		wantTitle string
	}{
		{"expired", now.Add(-48 * time.Hour), now.Add(-time.Hour), "expired"},
		{"not yet valid", now.Add(time.Hour), now.Add(48 * time.Hour), "not yet valid"},
		{"expires soon", now.Add(-time.Hour), now.Add(48 * time.Hour), "expires soon"},
	}
	for _, c := range cases {
		srv := tlsServerWithCert(t, makeCert(t, c.notBefore, c.notAfter, []string{"localhost"}))
		sc, err := NewScanner(srv.URL, 5*time.Second, "test", true, "")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range checkTLS(sc) {
			if strings.Contains(strings.ToLower(f.Title), c.wantTitle) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: expected TLS finding containing %q", c.name, c.wantTitle)
		}
	}
}

func TestTLSSNISent(t *testing.T) {
	now := time.Now()
	good := makeCert(t, now.Add(-time.Hour), now.Add(90*24*time.Hour), []string{"localhost"})
	expired := makeCert(t, now.Add(-48*time.Hour), now.Add(-time.Hour), []string{"localhost"})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "localhost" {
			return &good, nil
		}
		return &expired, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	sc, err := NewScanner(url, 5*time.Second, "test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkTLS(sc) {
		if strings.Contains(f.Title, "expired") {
			t.Errorf("inspection dial sent no SNI and got the default (expired) cert: %s", f.Title)
		}
	}
}

func TestHTMLReportSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "important.txt")
	os.WriteFile(target, []byte("keep me"), 0o644)
	link := filepath.Join(dir, "report.html")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	err := writeHTMLReport(link, []TargetResult{{Target: "https://example.com"}}, time.Second)
	if err == nil {
		t.Error("writing through a symlink should be refused")
	}
	data, _ := os.ReadFile(target)
	if string(data) != "keep me" {
		t.Error("symlink target was overwritten")
	}
}

func TestUserAgentSanitized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.UserAgent())
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "evil\r\nInjected: 1", false, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _, body, _, err := sc.fetch("/")
	if err != nil {
		t.Fatalf("fetch with CRLF user-agent failed: %v", err)
	}
	if strings.Contains(body, "Injected") && strings.Contains(body, "\n") {
		t.Errorf("header injection via user-agent: %q", body)
	}
}

func TestWPScanTokenNotRedirected(t *testing.T) {
	var gotToken string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("Authorization")
		fmt.Fprint(w, `{}`)
	}))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/plugins/akismet", http.StatusFound)
	}))
	defer api.Close()
	old := wpScanAPIBase
	wpScanAPIBase = api.URL + "/"
	defer func() { wpScanAPIBase = old }()
	fetchWPScanEntry("plugins", "akismet", "secret-token", 5*time.Second)
	if gotToken != "" {
		t.Errorf("WPScan token leaked to redirect target: %q", gotToken)
	}
}

func TestEnvAndSQLMarkerVariants(t *testing.T) {
	sc := serveBody(t, 200, nil, "APP_KEY=base64:xyz\n")
	found := false
	for _, f := range checkExposedFiles(sc) {
		if strings.Contains(f.Title, ".env") {
			found = true
		}
	}
	if !found {
		t.Error(".env with APP_KEY only not detected")
	}
	sc2 := serveBody(t, 200, nil, "INSERT INTO wp_users VALUES (1);\n")
	found = false
	for _, f := range checkBackupArtifacts(sc2) {
		if strings.Contains(f.Title, "dump.sql") {
			found = true
		}
	}
	if !found {
		t.Error("dump.sql with INSERT only not detected")
	}
}

func TestCORSNullOrigin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == "null" {
			w.Header().Set("Access-Control-Allow-Origin", "null")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 5*time.Second, "test", false, "")
	if got := checkCORS(sc); len(got) == 0 {
		t.Error("reflected null origin with credentials not flagged")
	}
}
