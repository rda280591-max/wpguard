package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeVulnerable serves pages that mimic a WordPress site with known
// issues. Every check in the registry should find something here.
func fakeVulnerable() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method == "TRACE" {
			_, _ = w.Write([]byte("TRACE / HTTP/1.1\r\nHost: example\r\n"))
			return
		}
		if r.Method == "OPTIONS" {
			w.Header().Set("Allow", "GET, POST, OPTIONS, PUT, DELETE")
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.RawQuery == "author=1" {
			http.Redirect(w, r, "/author/admin/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.3.1")
		// Dangerously misconfigured CORS: reflect any Origin and allow
		// credentials. Without an Origin header, fall back to "*", so
		// the server-info check still sees the wildcard.
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Add("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/")
		w.Header().Add("Set-Cookie", "sessionid=abc; path=/")
		// Deliberately no security headers. The comment below holds
		// fake secrets, made up for the test and a
		// PHP warning, so the secrets-in-source and php-errors checks
		// have something to find.
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.8.1" />` +
			`<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css">` +
			`<script src="/wp-content/plugins/contact-form-7/js/scripts.js"></script>` +
			`<script src="/wp-content/plugins/woocommerce/assets/js/frontend.js"></script>` +
			`<script src="/wp-content/plugins/akismet/akismet.js?ver=5.3.2"></script>` +
			`<script src="/wp-includes/js/jquery/jquery.min.js?ver=6.8.1"></script>` +
			`<script>var cfg={api_key:"sk-test-1234567890abcdef"};</script>` +
			`<!-- leaked config (fixture only, all values fake): AKIAFAKEFAKEFAKEFAKE, AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEXYZwx, xoxb-FAKEFAKEFAKE, -----BEGIN RSA PRIVATE KEY-----, token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.FAKEFAKEFAKEFAKEFAKE, db at 192.168.1.10, contact admin@example.com -->` +
			`<!-- PHP Warning: Undefined variable $x in /var/www/html/index.php on line 12 -->` +
			`</head><body>hi</body></html>`))
	})
	mux.HandleFunc("/readme.html", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><h1>WordPress</h1><p>Version 6.8.1</p></body></html>`))
	})
	mux.HandleFunc("/wp-json/wp/v2/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":1,"name":"admin","slug":"admin"}]`))
	})
	mux.HandleFunc("/xmlrpc.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`XML-RPC server accepts POST requests only.`))
	})
	mux.HandleFunc("/wp-content/uploads/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>Index of /wp-content/uploads/</title></head></html>`))
	})
	mux.HandleFunc("/wp-content/debug.log", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[01-Jan-2026 00:00:00 UTC] PHP Notice: Undefined index in /var/www/html/wp-content/plugins/x/y.php"))
	})
	mux.HandleFunc("/license.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`WordPress - Web publishing software, licensed under the GPL.`))
	})
	mux.HandleFunc("/phpinfo.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.3.1</h1></body></html>`))
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n"))
	})
	mux.HandleFunc("/wp-config.php", func(w http.ResponseWriter, r *http.Request) {
		// Normal behavior: PHP executes and outputs nothing.
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/wp-content/plugins/woocommerce/readme.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("=== WooCommerce ===\nStable tag: 9.3.1\n"))
	})
	mux.HandleFunc("/wp-content/themes/twentytwentyfour/style.css", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.2\n*/\n"))
	})
	mux.HandleFunc("/wp-json/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"Test Site","namespaces":["oembed/1.0","wp/v2"],"routes":{}}`))
	})
	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		if dest := r.URL.Query().Get("redirect_to"); strings.HasPrefix(dest, "https://evil.example.com") || strings.HasPrefix(dest, "//evil.example.com") {
			http.Redirect(w, r, dest, http.StatusFound)
			return
		}
		if r.URL.Query().Get("action") == "register" {
			_, _ = w.Write([]byte(`<html><body><form name="registerform" id="registerform"><input name="user_login"><input name="user_email"></form></body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><form name="loginform"><input name="log"></form></body></html>`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /wp-admin/\n"))
	})
	mux.HandleFunc("/feed/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><rss version="2.0"><channel><title>Test</title><generator>https://wordpress.org/?v=6.8.1</generator></channel></rss>`))
	})
	mux.HandleFunc("/wp-config.php.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<?php define('DB_NAME', 'wp');"))
	})
	mux.HandleFunc("/wp-config.php.swp", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("b0VIM\x00DB_NAME wp"))
	})
	mux.HandleFunc("/wp-config.php.orig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<?php define('DB_NAME', 'wp');"))
	})
	mux.HandleFunc("/backup.sql", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CREATE TABLE wp_posts (ID bigint);"))
	})
	mux.HandleFunc("/db.sql", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CREATE TABLE wp_users (ID bigint);"))
	})
	mux.HandleFunc("/.env.local", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DB_HOST=localhost\nDB_PASSWORD=secret\n"))
	})
	mux.HandleFunc("/wp-admin/install.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><h1>WordPress › Installation</h1><form><input name="weblog_title"><input name="user_name"><input name="admin_email"></form></body></html>`))
	})
	mux.HandleFunc("/wp-admin/setup-config.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><h1>WordPress › Setup Configuration File</h1><form><input name="dbname"><input name="uname"></form></body></html>`))
	})
	// v0.5.0 fixtures.
	mux.HandleFunc("/error_log", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[01-Jan-2026 00:00:00 UTC] PHP Fatal error: Call to undefined function foo() in /var/www/html/index.php on line 3\nStack trace:\n#0 /var/www/html/index.php(3): foo()\n"))
	})
	mux.HandleFunc("/installer.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>Duplicator Installer</title></head><body>Duplicator installer: deploy the package</body></html>`))
	})
	mux.HandleFunc("/dump.sql", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("CREATE TABLE wp_options (option_id bigint);"))
	})
	mux.HandleFunc("/site.zip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write([]byte("PK\x03\x04fake zip"))
	})
	mux.HandleFunc("/backup.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write([]byte("fake gzip"))
	})
	mux.HandleFunc("/composer.lock", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"packages": [{"name": "vendor/pkg", "version": "1.0.0"}]}`))
	})
	mux.HandleFunc("/.htaccess", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("RewriteEngine On\nRewriteRule ^index\\.php$ - [L]\n"))
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"RootQuery"}}}}`))
	})
	mux.HandleFunc("/server-status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>Apache Server Status</title></head><body>Server uptime</body></html>`))
	})
	mux.HandleFunc("/phpmyadmin/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>phpMyAdmin</title></head><body>Welcome to phpMyAdmin</body></html>`))
	})
	mux.HandleFunc("/wp-cron.php", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/wp-sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>http://example.com/author/admin/</loc></url></urlset>`))
	})
	return httptest.NewServer(mux)
}

// fakeClean serves a hardened site: every header present, nothing
// exposed. All checks except "tls" (plain HTTP is expected on a local
// test server) must stay silent here.
func fakeClean() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method == "TRACE" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=()")
		w.Header().Add("Set-Cookie", "sessionid=abc; path=/; Secure; HttpOnly; SameSite=Lax")
		_, _ = w.Write([]byte(`<html><head><title>clean</title></head><body>hi</body></html>`))
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nDisallow:\n"))
	})
	return httptest.NewServer(mux)
}

// fakeStableCheck mimics the wordpress.org stable-check API.
func fakeStableCheck() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"6.9":"latest","6.8.1":"outdated","6.8":"outdated","5.0":"insecure"}`))
	}))
}

func scan(t *testing.T, target string, skipTLS bool) []Finding {
	t.Helper()
	sc, err := NewScanner(target, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	var out []Finding
	for _, c := range allChecks {
		if skipTLS && c.Name == "tls" {
			continue
		}
		out = append(out, c.Run(sc)...)
	}
	return out
}

func TestVulnerableFixture(t *testing.T) {
	api := fakeStableCheck()
	defer api.Close()
	oldURL := wpStableCheckURL
	wpStableCheckURL = api.URL
	defer func() { wpStableCheckURL = oldURL }()

	srv := fakeVulnerable()
	defer srv.Close()
	findings := scan(t, srv.URL, false)

	seen := map[string]int{}
	for _, f := range findings {
		seen[f.Check]++
		if strings.Contains(f.Title, "wp-config.php served") {
			t.Errorf("false positive: empty wp-config.php must not be reported: %+v", f)
		}
	}
	for _, want := range []string{"security-headers", "wp-version", "outdated-wp", "plugins-themes", "exposed-files", "install-leftover", "directory-listing", "user-enumeration", "xmlrpc", "tls", "cookies", "server-info", "wp-json-info", "login-exposure", "registration-open", "http-methods", "robots", "error-logs", "backup-artifacts", "config-files", "secrets-in-source", "php-errors", "cors-misconfig", "graphql-introspection", "server-status", "wp-cron", "open-redirect", "sitemap-leaks"} {
		if seen[want] == 0 {
			t.Errorf("check %q found nothing on the vulnerable fixture", want)
		}
	}
	if seen["security-headers"] != 6 {
		t.Errorf("expected 6 security-header findings (5 missing headers + framable login page), got %d", seen["security-headers"])
	}
	if seen["plugins-themes"] != 2 {
		t.Errorf("expected 2 plugins-themes findings (plugins + themes), got %d", seen["plugins-themes"])
	}
	if seen["exposed-files"] != 10 {
		t.Errorf("expected 10 exposed-files findings (debug.log, license.txt, phpinfo, .git/config + 6 new: wp-config.txt/swp/orig, backup.sql, db.sql, .env.local), got %d", seen["exposed-files"])
	}
	if seen["install-leftover"] != 2 {
		t.Errorf("expected 2 install-leftover findings (install.php + setup-config.php), got %d", seen["install-leftover"])
	}
	if seen["http-methods"] != 2 {
		t.Errorf("expected 2 http-methods findings (TRACE + dangerous methods), got %d", seen["http-methods"])
	}
	if seen["error-logs"] != 1 {
		t.Errorf("expected 1 error-logs finding (/error_log), got %d", seen["error-logs"])
	}
	if seen["backup-artifacts"] != 4 {
		t.Errorf("expected 4 backup-artifacts findings (installer.php, dump.sql, site.zip, backup.tar.gz), got %d", seen["backup-artifacts"])
	}
	if seen["config-files"] != 2 {
		t.Errorf("expected 2 config-files findings (composer.lock, .htaccess), got %d", seen["config-files"])
	}
	if seen["secrets-in-source"] != 8 {
		t.Errorf("expected 8 secrets-in-source findings (AWS key, private key, Google key, Slack token, JWT, hardcoded credential, internal IP, email), got %d", seen["secrets-in-source"])
	}
	if seen["php-errors"] != 1 {
		t.Errorf("expected 1 php-errors finding (homepage warning), got %d", seen["php-errors"])
	}
	if seen["cors-misconfig"] != 1 {
		t.Errorf("expected 1 cors-misconfig finding (origin reflection on /), got %d", seen["cors-misconfig"])
	}
	if seen["server-status"] != 2 {
		t.Errorf("expected 2 server-status findings (server-status, phpmyadmin), got %d", seen["server-status"])
	}
	// The new version-disclosure sources must fire too.
	titles := ""
	for _, f := range findings {
		titles += f.Title + "\n"
	}
	for _, want := range []string{"RSS feed generator", "core asset URLs", "installation wizard", "setup-config wizard", "registration is open", "Dangerous HTTP methods", "error log is publicly readable", "installer.php is reachable", "composer.lock is public", "AWS access key", "PHP error output visible", "CORS reflects arbitrary origins", "introspection is enabled", "server-status page is public", "wp-cron.php is publicly triggerable", "Open redirect in wp-login.php", "Sitemap exposes author archives"} {
		if !strings.Contains(titles, want) {
			t.Errorf("expected a finding titled with %q on the vulnerable fixture", want)
		}
	}
	// Every finding on the vulnerable fixture must carry remediation.
	for _, f := range findings {
		if f.Remediation == "" {
			t.Errorf("finding %q (%s) has no remediation", f.Title, f.Check)
		}
	}
	// The author slug is "admin", so that finding must be MEDIUM.
	for _, f := range findings {
		if f.Check == "user-enumeration" && strings.Contains(f.Title, "admin") && f.Severity != SevMedium {
			t.Errorf("admin username finding should be MEDIUM, got %s", f.Severity)
		}
	}
	// Plugin/theme versions must be resolved from readme.txt/style.css,
	// and from asset ?ver= parameters when the files are not public.
	joined := ""
	for _, f := range findings {
		joined += f.Detail + "\n"
	}
	for _, want := range []string{"woocommerce 9.3.1", "twentytwentyfour 1.2", "contact-form-7 unknown", "akismet 5.3.2"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected plugin/theme detail to contain %q", want)
		}
	}
}

func TestCleanFixture(t *testing.T) {
	api := fakeStableCheck()
	defer api.Close()
	oldURL := wpStableCheckURL
	wpStableCheckURL = api.URL
	defer func() { wpStableCheckURL = oldURL }()

	srv := fakeClean()
	defer srv.Close()
	if findings := scan(t, srv.URL, true); len(findings) != 0 {
		t.Errorf("expected no findings on the clean fixture, got %d: %+v", len(findings), findings)
	}
}

func TestWPVersionFromGenerator(t *testing.T) {
	cases := []struct {
		html string
		want string
	}{
		{`<meta name="generator" content="WordPress 6.8.1" />`, "6.8.1"},
		{`<meta content="WordPress 6.7" name="generator">`, "6.7"},
		{`<meta name="generator" content="Joomla! 5.0" />`, ""},
		{`<html><head><title>no meta here</title></head></html>`, ""},
	}
	for _, c := range cases {
		if got := wpVersionFromGenerator(c.html); got != c.want {
			t.Errorf("wpVersionFromGenerator(%q) = %q, want %q", c.html, got, c.want)
		}
	}
}

func TestWPReleaseStatus(t *testing.T) {
	api := fakeStableCheck()
	defer api.Close()
	oldURL := wpStableCheckURL
	wpStableCheckURL = api.URL
	defer func() { wpStableCheckURL = oldURL }()

	cases := []struct {
		version string
		want    string
	}{
		{"6.9", "latest"},
		{"6.8.1", "outdated"},
		{"5.0", "insecure"},
		{"6.8", "outdated"}, // two-part version matches its branch
		{"99.0", ""},        // unknown version
	}
	for _, c := range cases {
		if got := wpReleaseStatus(c.version, 5*time.Second); got != c.want {
			t.Errorf("wpReleaseStatus(%q) = %q, want %q", c.version, got, c.want)
		}
	}
}

func TestWPReleaseStatusAPIDown(t *testing.T) {
	oldURL := wpStableCheckURL
	wpStableCheckURL = "http://127.0.0.1:1/" // nothing listens here
	defer func() { wpStableCheckURL = oldURL }()
	if got := wpReleaseStatus("6.8.1", time.Second); got != "" {
		t.Errorf("wpReleaseStatus with dead API = %q, want empty (silent skip)", got)
	}
}

func TestUniqueMatches(t *testing.T) {
	body := `<script src="/wp-content/plugins/akismet/x.js"></script><script src="/wp-content/plugins/akismet/y.js"></script><link href="/wp-content/plugins/woocommerce/z.css">`
	got := uniqueMatches(pluginSlugRe, body)
	if len(got) != 2 || got[0] != "akismet" || got[1] != "woocommerce" {
		t.Errorf("uniqueMatches = %v, want [akismet woocommerce]", got)
	}
	if got := uniqueMatches(themeSlugRe, body); len(got) != 0 {
		t.Errorf("uniqueMatches(themes) = %v, want empty", got)
	}
}

func TestJoinSlugs(t *testing.T) {
	if got := joinSlugs([]string{"a", "b"}); got != "a, b" {
		t.Errorf("joinSlugs short = %q", got)
	}
	many := make([]string, 15)
	for i := range many {
		many[i] = string(rune('a' + i))
	}
	if got := joinSlugs(many); !strings.HasSuffix(got, ", +3 more") {
		t.Errorf("joinSlugs long = %q, want +3 more suffix", got)
	}
}

func TestNewScannerRejectsBadURLs(t *testing.T) {
	for _, bad := range []string{"", "notaurl", "ftp://example.com", "https://"} {
		if _, err := NewScanner(bad, time.Second, "x", false, ""); err == nil {
			t.Errorf("NewScanner(%q) should fail", bad)
		}
	}
	sc, err := NewScanner("https://example.com/some/path/", time.Second, "x", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if sc.base != "https://example.com/some/path" {
		t.Errorf("base = %q, want https://example.com/some/path (subdirectory installs keep their prefix)", sc.base)
	}
	sc, err = NewScanner("https://example.com", time.Second, "x", false, "alice:s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if sc.authUser != "alice" || sc.authPass != "s3cret" {
		t.Errorf("auth parsed as %q/%q, want alice/s3cret", sc.authUser, sc.authPass)
	}
	sc, err = NewScanner("https://example.com", time.Second, "x", false, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if sc.authUser != "bob" || sc.authPass != "" {
		t.Errorf("auth without colon parsed as %q/%q, want bob/\"\"", sc.authUser, sc.authPass)
	}
}

func TestTLSCheckSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, f := range checkTLS(sc) {
		titles = append(titles, f.Title)
	}
	joined := strings.Join(titles, "\n")
	if !strings.Contains(joined, "self-signed") {
		t.Errorf("expected a self-signed finding, got: %s", joined)
	}
	if !strings.Contains(joined, "does not verify") {
		t.Errorf("expected a does-not-verify finding, got: %s", joined)
	}
}

func TestCollectTargets(t *testing.T) {
	dir := t.TempDir()
	listPath := filepath.Join(dir, "urls.txt")
	content := "# comment\n\nhttps://a.example.com\n  https://b.example.com  \n"
	if err := os.WriteFile(listPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := collectTargets("https://single.example.com", listPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://single.example.com", "https://a.example.com", "https://b.example.com"}
	if len(targets) != len(want) {
		t.Fatalf("collectTargets = %v, want %v", targets, want)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Errorf("collectTargets[%d] = %q, want %q", i, targets[i], want[i])
		}
	}
	if _, err := collectTargets("", filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("collectTargets with missing list file should fail")
	}
}

func TestScanTargetUnreachable(t *testing.T) {
	res := scanTarget("http://127.0.0.1:1", scanOptions{timeout: time.Second, userAgent: "x"})
	if len(res.Findings) != 1 || res.Findings[0].Check != "connectivity" {
		t.Errorf("unreachable target should yield one connectivity finding, got %+v", res.Findings)
	}
	res = scanTarget("notaurl", scanOptions{timeout: time.Second, userAgent: "x"})
	if len(res.Findings) != 1 || res.Findings[0].Check != "connectivity" {
		t.Errorf("invalid target should yield one connectivity finding, got %+v", res.Findings)
	}
}

func TestScanTargetFindingsOrder(t *testing.T) {
	api := fakeStableCheck()
	defer api.Close()
	oldURL := wpStableCheckURL
	wpStableCheckURL = api.URL
	defer func() { wpStableCheckURL = oldURL }()

	srv := fakeVulnerable()
	defer srv.Close()
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "x"})
	// Findings must appear in registry order even though checks run
	// in parallel.
	last := -1
	for _, f := range res.Findings {
		idx := -1
		for i, c := range allChecks {
			if c.Name == f.Check {
				idx = i
				break
			}
		}
		if idx < last {
			t.Fatalf("findings out of registry order: %q after index %d", f.Check, last)
		}
		last = idx
	}
	if res.Requests == 0 {
		t.Error("scanTarget should record the HTTP request count, got 0")
	}
}

func TestParseCookieFlags(t *testing.T) {
	name, flags := parseCookieFlags("sessionid=abc; path=/; Secure; HttpOnly; SameSite=Lax")
	if name != "sessionid" || !flags["secure"] || !flags["httponly"] || !flags["samesite"] {
		t.Errorf("parseCookieFlags = %q %v", name, flags)
	}
	name, flags = parseCookieFlags("plain=1; path=/")
	if name != "plain" || flags["secure"] || flags["httponly"] || flags["samesite"] {
		t.Errorf("parseCookieFlags = %q %v", name, flags)
	}
}

func TestHTMLReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	results := []TargetResult{{
		Target: "https://example.com",
		Findings: []Finding{
			{Check: "tls", Severity: SevHigh, Title: "TLS certificate is expired", Detail: "Expired on 2026-01-01.", URL: "https://example.com"},
			{Check: "robots", Severity: SevInfo, Title: "XSS <script>alert(1)</script> must be escaped", Detail: "", URL: ""},
		},
	}}
	if err := writeHTMLReport(path, results, time.Second); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(body)
	for _, want := range []string{"https://example.com", "TLS certificate is expired", `badge HIGH`, "wpguard " + version} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Error("HTML report must escape finding text")
	}
}

func TestWPVersionFromFeed(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{`<generator>https://wordpress.org/?v=6.8.1</generator>`, "6.8.1"},
		{`<generator>https://wordpress.org/?v=6.7</generator>`, "6.7"},
		{`<generator>https://example.com/feed</generator>`, ""},
		{`<rss></rss>`, ""},
	}
	for _, c := range cases {
		if got := wpVersionFromFeed(c.body); got != c.want {
			t.Errorf("wpVersionFromFeed(%q) = %q, want %q", c.body, got, c.want)
		}
	}
}

func TestVersionFromAsset(t *testing.T) {
	body := `<script src="/wp-content/plugins/akismet/akismet.js?ver=5.3.2"></script>` +
		`<link href="/wp-content/themes/twentytwentyfour/style.css?ver=1.2">` +
		`<script src="/wp-content/plugins/woocommerce/x.js"></script>`
	if got := versionFromAsset(body, "plugins", "akismet"); got != "5.3.2" {
		t.Errorf("versionFromAsset(akismet) = %q, want 5.3.2", got)
	}
	if got := versionFromAsset(body, "themes", "twentytwentyfour"); got != "1.2" {
		t.Errorf("versionFromAsset(twentytwentyfour) = %q, want 1.2", got)
	}
	if got := versionFromAsset(body, "plugins", "woocommerce"); got != "" {
		t.Errorf("versionFromAsset(woocommerce) = %q, want empty (no ?ver=)", got)
	}
	if got := versionFromAsset(body, "plugins", "missing"); got != "" {
		t.Errorf("versionFromAsset(missing) = %q, want empty", got)
	}
}

func TestWorstSeverity(t *testing.T) {
	if got := worstSeverity(nil); got != "" {
		t.Errorf("worstSeverity(nil) = %q, want empty", got)
	}
	if got := worstSeverity([]Finding{{Severity: SevInfo}, {Severity: SevLow}}); got != SevLow {
		t.Errorf("worstSeverity = %q, want LOW", got)
	}
	if got := worstSeverity([]Finding{{Severity: SevLow}, {Severity: SevCritical}, {Severity: SevHigh}}); got != SevCritical {
		t.Errorf("worstSeverity = %q, want CRITICAL", got)
	}
}

func TestHSTSValueParsing(t *testing.T) {
	weak := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=300")
		_, _ = w.Write([]byte("ok"))
	}))
	defer weak.Close()
	sc, err := NewScanner(weak.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	titles := ""
	for _, f := range checkSecurityHeaders(sc) {
		titles += f.Title + "\n"
	}
	for _, want := range []string{"max-age is too short", "without includeSubDomains"} {
		if !strings.Contains(titles, want) {
			t.Errorf("expected HSTS finding %q, got:\n%s", want, titles)
		}
	}

	strong := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		_, _ = w.Write([]byte("ok"))
	}))
	defer strong.Close()
	sc, err = NewScanner(strong.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkSecurityHeaders(sc) {
		if strings.Contains(f.Title, "max-age is too short") || strings.Contains(f.Title, "without includeSubDomains") {
			t.Errorf("unexpected HSTS-value finding for a strong header: %q", f.Title)
		}
	}
}

// makeTestCert generates a self-signed RSA certificate with the given
// key size, for TLS tests that need a specific key strength.
func makeTestCert(t *testing.T, bits int) tls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// startTLSFixture starts an HTTPS server with the given certificate
// and TLS config overrides.
func startTLSFixture(t *testing.T, cert tls.Certificate, conf *tls.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	if conf == nil {
		conf = &tls.Config{}
	}
	conf.Certificates = []tls.Certificate{cert}
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestTLSWeakKey(t *testing.T) {
	weak := startTLSFixture(t, makeTestCert(t, 1024), nil)
	sc, err := NewScanner(weak.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range checkTLS(sc) {
		if strings.Contains(f.Title, "weak RSA key") {
			found = true
			if f.Severity != SevHigh {
				t.Errorf("weak RSA key finding should be HIGH, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected a weak-RSA-key finding for a 1024-bit certificate")
	}

	strong := startTLSFixture(t, makeTestCert(t, 2048), nil)
	sc, err = NewScanner(strong.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkTLS(sc) {
		if strings.Contains(f.Title, "weak RSA key") || strings.Contains(f.Title, "weak EC key") {
			t.Errorf("unexpected weak-key finding for a 2048-bit certificate: %q", f.Title)
		}
	}
}

func TestTLSOldVersion(t *testing.T) {
	srv := startTLSFixture(t, makeTestCert(t, 2048), &tls.Config{
		MinVersion: tls.VersionTLS11,
		MaxVersion: tls.VersionTLS11,
	})
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range checkTLS(sc) {
		if strings.Contains(f.Title, "Weak TLS version") {
			found = true
		}
	}
	if !found {
		t.Error("expected a weak-TLS-version finding for a TLS 1.1-only server")
	}
}

func TestBasicAuthHeader(t *testing.T) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "alice:s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if status, _, _, _, err := sc.fetch("/"); err != nil || status != 200 {
		t.Errorf("authenticated fetch = status %d, err %v, want 200", status, err)
	}

	sc, err = NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if status, _, _, _, err := sc.fetch("/"); err != nil || status != 401 {
		t.Errorf("unauthenticated fetch = status %d, err %v, want 401", status, err)
	}
}

func TestRedactSecret(t *testing.T) {
	if got := redactSecret("AKIAFAKEFAKEFAKEFAKE"); got != "AKIAFAKE…[redacted]" {
		t.Errorf("redactSecret(AWS key) = %q", got)
	}
	if got := redactSecret("short"); got != "[redacted]" {
		t.Errorf("redactSecret(short) = %q, want fully redacted", got)
	}
	if got := redactSecret("123456789012"); got != "12345678…[redacted]" {
		t.Errorf("redactSecret(12 chars) = %q, want prefix only", got)
	}
}

// TestSecretsDoNotLeak runs the secrets check against a page holding a
// fake AWS key and asserts the report never contains the full key.
func TestSecretsDoNotLeak(t *testing.T) {
	const key = "AKIAFAKEFAKEFAKEFAKE"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>key " + key + "</body></html>"))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range checkSecretsInSource(sc) {
		joined := f.Title + f.Detail + f.Evidence
		if strings.Contains(joined, key) {
			t.Errorf("finding leaks the full secret: %+v", f)
		}
		if strings.Contains(f.Title, "AWS access key") {
			found = true
			if f.Severity != SevHigh {
				t.Errorf("AWS key finding should be HIGH, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected an AWS access key finding")
	}
}

func TestCORSFixedAllowList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://allowed.example.com")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if findings := checkCORS(sc); len(findings) != 0 {
		t.Errorf("fixed allow-list should stay silent, got %+v", findings)
	}
}

func TestGraphQLIntrospectionDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":[{"message":"introspection is disabled"}]}`))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	findings := checkGraphQL(sc)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 GraphQL finding, got %+v", findings)
	}
	if findings[0].Severity != SevInfo || !strings.Contains(findings[0].Title, "appears disabled") {
		t.Errorf("unexpected GraphQL finding: %+v", findings[0])
	}
}

func TestOpenRedirectNegative(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><form name="loginform"><input name="log"></form></body></html>`))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if findings := checkOpenRedirect(sc); len(findings) != 0 {
		t.Errorf("login page without redirect should stay silent, got %+v", findings)
	}
}

func TestWPCronSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>" + strings.Repeat("not found page content ", 30) + "</body></html>"))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if findings := checkWPCron(sc); len(findings) != 0 {
		t.Errorf("soft-404 wp-cron page should stay silent, got %+v", findings)
	}
}

func TestNoFollowFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("landed"))
	}))
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	status, hdr, _, err := sc.fetchNoFollow("/")
	if err != nil || status != 302 {
		t.Errorf("fetchNoFollow = status %d, err %v, want 302", status, err)
	}
	if loc := hdr.Get("Location"); loc != "/target" {
		t.Errorf("fetchNoFollow Location = %q, want /target", loc)
	}
	status, _, body, _, err := sc.fetch("/")
	if err != nil || status != 200 || !strings.Contains(body, "landed") {
		t.Errorf("fetch should follow to 200, got status %d, body %q, err %v", status, body, err)
	}
}

func TestScanTargetAuthGate(t *testing.T) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("<html><head><title>lab</title></head><body>hi</body></html>"))
	}))
	defer srv.Close()

	// Without credentials the scan must report the gate itself, not
	// findings about the 401 page.
	res := scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "x"})
	if len(res.Findings) != 1 || res.Findings[0].Check != "connectivity" || !strings.Contains(res.Findings[0].Title, "requires HTTP authentication") {
		t.Errorf("auth gate without creds should yield one connectivity finding, got %+v", res.Findings)
	}
	// Wrong credentials: same gate finding.
	res = scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "x", auth: "alice:wrong"})
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "requires HTTP authentication") {
		t.Errorf("auth gate with wrong creds should yield one connectivity finding, got %+v", res.Findings)
	}
	// Right credentials: the scan runs the real checks (plain HTTP
	// alone must surface the TLS finding).
	res = scanTarget(srv.URL, scanOptions{timeout: 5 * time.Second, userAgent: "x", auth: "alice:s3cret"})
	for _, f := range res.Findings {
		if f.Check == "connectivity" {
			t.Errorf("authenticated scan should not report connectivity, got %+v", res.Findings)
		}
	}
	foundTLS := false
	for _, f := range res.Findings {
		if f.Check == "tls" {
			foundTLS = true
		}
	}
	if !foundTLS {
		t.Errorf("authenticated scan should include the TLS finding, got %+v", res.Findings)
	}
}

// ---------------------------------------------------------------------------
// vuln-db (WPScan API) tests, v0.6.0
// ---------------------------------------------------------------------------

// fakeWPScanAPI serves canned WPScan API v3 responses. mode "limit" makes
// every request return 429. hits counts the requests received.
func fakeWPScanAPI(t *testing.T, mode string, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	entries := map[string]string{
		"/api/v3/wordpresses/6 8 1":       `{"6.8.1":{"latest_version":"6.8.3","vulnerabilities":[{"title":"WordPress <= 6.8.1 - Test Vuln","fixed_in":"6.8.2","references":{"cve":["CVE-2026-0001"],"url":["https://example.com/advisory"]}}]}}`,
		"/api/v3/plugins/woocommerce":     `{"woocommerce":{"latest_version":"9.4.0","vulnerabilities":[{"title":"WooCommerce <= 9.3.1 - Test Vuln","fixed_in":"9.4.0","references":{"cve":["CVE-2026-0002"],"url":[]}},{"title":"WooCommerce <= 9.0.0 - Old Vuln","fixed_in":"9.0.0","references":{"cve":[],"url":[]}}]}}`,
		"/api/v3/themes/twentytwentyfour": `{"twentytwentyfour":{"latest_version":"1.3","vulnerabilities":[{"title":"Twenty Twenty-Four - Unfixed Vuln","fixed_in":null,"references":{"cve":[],"url":[]}}]}}`,
	}
	// A slug with 7 vulnerabilities, for the per-component cap test.
	var many strings.Builder
	many.WriteString(`{"manyvulns":{"latest_version":"2.0","vulnerabilities":[`)
	for i := 0; i < 7; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"title":"Vuln %d","fixed_in":"2.0","references":{"cve":[],"url":[]}}`, i+1)
	}
	many.WriteString(`]}}`)
	entries["/api/v3/plugins/manyvulns"] = many.String()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Token token=test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if mode == "limit" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		body, ok := entries[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

// pointWPScanAt redirects the WPScan API base at srv for the test.
func pointWPScanAt(t *testing.T, srv *httptest.Server) {
	t.Helper()
	old := wpScanAPIBase
	wpScanAPIBase = srv.URL + "/api/v3/"
	t.Cleanup(func() { wpScanAPIBase = old })
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2", "1.2", 0},
		{"1.2", "1.2.0", 0},
		{"1.2", "1.10", -1},
		{"1.10", "1.2", 1},
		{"6.8.1", "6.8.2", -1},
		{"9.3.1", "9.4.0", -1},
		{"2.0", "10.0", -1},
		{"1.0-beta", "1.0", -1},
		{"1.0", "1.0-beta", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.2a", "1.2b", -1},
		{"", "0", 0},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVulnDBNoKeySilent(t *testing.T) {
	site := fakeVulnerable()
	defer site.Close()
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	sc, err := NewScanner(site.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := checkVulnDB(sc); len(got) != 0 {
		t.Errorf("without a key vuln-db should stay silent, got %d findings", len(got))
	}
	if hits.Load() != 0 {
		t.Errorf("without a key vuln-db must not call the API, got %d requests", hits.Load())
	}
}

func TestVulnDBFindings(t *testing.T) {
	site := fakeVulnerable()
	defer site.Close()
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	sc, err := NewScanner(site.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	sc.wpscanKey = "test-token"
	findings := checkVulnDB(sc)
	// Core (6.8.1 < 6.8.2), WooCommerce (9.3.1 < 9.4.0; the 9.0.0 vuln is
	// already fixed), theme (unfixed). Akismet 404s, contact-form-7 has no
	// detectable version, so neither is reported.
	if len(findings) != 3 {
		t.Fatalf("want 3 vuln-db findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Severity != SevHigh {
			t.Errorf("finding %q: severity %s, want HIGH", f.Title, f.Severity)
		}
		if f.Remediation == "" || f.Detail == "" {
			t.Errorf("finding %q: missing detail/remediation", f.Title)
		}
	}
	if !strings.Contains(findings[0].Title, "WordPress core") {
		t.Errorf("first finding should be core, got %q", findings[0].Title)
	}
	if !strings.Contains(findings[1].Remediation, "9.4.0") {
		t.Errorf("woocommerce remediation should name the fixed version, got %q", findings[1].Remediation)
	}
	if len(findings[0].References) == 0 || !strings.Contains(findings[0].References[0], "CVE-2026-0001") {
		t.Errorf("core finding should reference the CVE, got %v", findings[0].References)
	}
	if !strings.Contains(findings[2].Evidence, "no fix released yet") {
		t.Errorf("theme finding should note there is no fix, got %q", findings[2].Evidence)
	}
	// One API request per detected component: core + 2 plugins + 1 theme.
	// contact-form-7 has no version so it is never looked up.
	if hits.Load() != 4 {
		t.Errorf("want 4 API requests, got %d", hits.Load())
	}
}

func TestVulnDBBadKey(t *testing.T) {
	site := fakeVulnerable()
	defer site.Close()
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	sc, err := NewScanner(site.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	sc.wpscanKey = "wrong-token"
	findings := checkVulnDB(sc)
	if len(findings) != 1 || findings[0].Severity != SevInfo || !strings.Contains(findings[0].Title, "key rejected") {
		t.Fatalf("want one INFO key-rejected finding, got %+v", findings)
	}
}

func TestVulnDBLimit(t *testing.T) {
	site := fakeVulnerable()
	defer site.Close()
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "limit", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	sc, err := NewScanner(site.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	sc.wpscanKey = "test-token"
	findings := checkVulnDB(sc)
	if len(findings) != 1 || findings[0].Severity != SevInfo || !strings.Contains(findings[0].Title, "limit reached") {
		t.Fatalf("want one INFO limit finding, got %+v", findings)
	}
	if hits.Load() != 1 {
		t.Errorf("after a 429 the check must stop querying, got %d requests", hits.Load())
	}
}

func TestVulnDBPerComponentCap(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><script src="/wp-content/plugins/manyvulns/x.js?ver=1.0"></script></head><body>hi</body></html>`))
	})
	site := httptest.NewServer(mux)
	defer site.Close()
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	sc, err := NewScanner(site.URL, 5*time.Second, "wpguard-test", false, "")
	if err != nil {
		t.Fatal(err)
	}
	sc.wpscanKey = "test-token"
	findings := checkVulnDB(sc)
	if len(findings) != maxVulnsPerComponent {
		t.Fatalf("want %d capped findings, got %d", maxVulnsPerComponent, len(findings))
	}
	if !strings.Contains(findings[len(findings)-1].Detail, "+2 more") {
		t.Errorf("last finding should note the overflow, got %q", findings[len(findings)-1].Detail)
	}
}

func TestWPScanAPIURLIgnoresEnv(t *testing.T) {
	// The token must only ever go to the real API, even if the
	// environment tries to redirect it.
	t.Setenv("WPGUARD_WPSCAN_API", "http://127.0.0.1:9/custom/")
	if got := wpScanAPIURL(); got != wpScanAPIBase {
		t.Errorf("env must not override the API URL, got %q", got)
	}
}

func TestFetchWPScanEntryNotFound(t *testing.T) {
	var hits atomic.Int64
	api := fakeWPScanAPI(t, "", &hits)
	defer api.Close()
	pointWPScanAt(t, api)
	entry, err := fetchWPScanEntry("plugins", "no-such-slug", "test-token", 5*time.Second)
	if err != nil || entry != nil {
		t.Errorf("unknown slug should return nil entry and no error, got %+v, %v", entry, err)
	}
}

func TestResolveWPScanKey(t *testing.T) {
	t.Setenv("WPGUARD_WPSCAN_KEY", "env-token")
	if got := resolveWPScanKey("flag-token"); got != "flag-token" {
		t.Errorf("flag should win over env, got %q", got)
	}
	if got := resolveWPScanKey(""); got != "env-token" {
		t.Errorf("empty flag should fall back to env, got %q", got)
	}
	t.Setenv("WPGUARD_WPSCAN_KEY", "  env-token  ")
	if got := resolveWPScanKey(""); got != "env-token" {
		t.Errorf("env value should be trimmed, got %q", got)
	}
	t.Setenv("WPGUARD_WPSCAN_KEY", "")
	if got := resolveWPScanKey(""); got != "" {
		t.Errorf("no flag and no env should be empty, got %q", got)
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":          "https://example.com",
		"  example.com/  ":     "https://example.com",
		"http://example.com":   "http://example.com",
		"https://example.com/": "https://example.com",
		"\"example.com\"":      "https://example.com",
		"sub.example.com:8080": "https://sub.example.com:8080",
		"":                     "",
	}
	for in, want := range cases {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
