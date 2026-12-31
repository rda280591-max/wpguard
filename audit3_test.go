package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func titles(findings []Finding) string {
	var parts []string
	for _, f := range findings {
		parts = append(parts, f.Check+": "+f.Title)
	}
	return strings.Join(parts, " | ")
}

func TestAudit3WAFBlockedHomepage(t *testing.T) {
	for _, code := range []int{403, 429, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			fmt.Fprint(w, "<html><title>Attention Required</title>blocked by WAF</html>")
		}))
		res := scanTarget(srv.URL, scanOptions{timeout: 2 * time.Second, userAgent: "wpguard/test"})
		srv.Close()
		if !strings.Contains(titles(res.Findings), "blocked") {
			t.Errorf("status %d: expected a blocked/incomplete finding, got %s", code, titles(res.Findings))
		}
		for _, f := range res.Findings {
			if f.Check == "security-headers" {
				t.Errorf("status %d: WAF page must not produce header findings: %s", code, titles(res.Findings))
			}
		}
	}
}

func TestAudit3HTTPToHTTPSRedirectNotPlainHTTP(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer tlsSrv.Close()
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()
	sc, err := NewScanner(httpSrv.URL, 2*time.Second, "wpguard/test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range checkTLS(sc) {
		if strings.Contains(f.Title, "plain HTTP") {
			t.Errorf("http that redirects to https must not be flagged plain HTTP: %s", titles(checkTLS(sc)))
		}
	}
}

func TestAudit3HTTPSDowngradeRedirect(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer httpSrv.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpSrv.URL+"/", http.StatusFound)
	}))
	defer tlsSrv.Close()
	sc, err := NewScanner(tlsSrv.URL, 2*time.Second, "wpguard/test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(titles(checkTLS(sc))), "downgrade") {
		t.Errorf("https redirecting to http must be flagged: %s", titles(checkTLS(sc)))
	}
}

func TestAudit3CookiesAfterHTTPSRedirectAndSameSiteNone(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "tracker=xyz; Path=/; HttpOnly; SameSite=None")
		fmt.Fprint(w, "ok")
	}))
	defer tlsSrv.Close()
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+"/", http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()
	sc, err := NewScanner(httpSrv.URL, 2*time.Second, "wpguard/test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkCookies(sc))
	if !strings.Contains(got, "without the Secure flag") {
		t.Errorf("cookies set on the https final URL need Secure check: %s", got)
	}
	if !strings.Contains(got, "SameSite=None") {
		t.Errorf("SameSite=None without Secure must be flagged: %s", got)
	}
}

func TestAudit3ReadmeSoft404Version(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>Our WordPress blog, theme Version 2.0 is out</body></html>")
	}))
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 2*time.Second, "wpguard/test", false, "")
	if v := detectedWPVersion(sc); v != "" {
		t.Errorf("soft-404 readme must not yield a version, got %q", v)
	}
	if got := titles(checkWPVersion(sc)); strings.Contains(got, "readme.html exposes") {
		t.Errorf("soft-404 readme must not be flagged: %s", got)
	}
}

func TestAudit3FileRedirectTo404Page(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/not-found/" {
			fmt.Fprintf(w, "<html>Sorry %d. Tip: never share PASSWORD= values or DB_NAME.</html>", time.Now().UnixNano())
			return
		}
		http.Redirect(w, r, "/not-found/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 2*time.Second, "wpguard/test", false, "")
	sc.primeSoft404()
	if got := titles(checkExposedFiles(sc)); got != "" {
		t.Errorf("redirect to a 404 article must not count as exposed files: %s", got)
	}
}

func TestAudit3WooCommerceRegistrationAndSitemapIndexAndOptions204(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/my-account/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form class="woocommerce-form-register"><input name="email"><input name="password"><button name="register">Register</button></form>`)
	})
	mux.HandleFunc("/sitemap_index.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<sitemapindex><sitemap><loc>https://example.com/author-sitemap.xml</loc></sitemap></sitemapindex>`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, PUT, DELETE")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sc, _ := NewScanner(srv.URL, 2*time.Second, "wpguard/test", false, "")
	if got := titles(checkRegistrationOpen(sc)); !strings.Contains(got, "registration is open") {
		t.Errorf("WooCommerce my-account registration not detected: %s", got)
	}
	if got := titles(checkSitemapLeaks(sc)); !strings.Contains(got, "author") {
		t.Errorf("sitemap_index.xml author sitemap not detected: %s", got)
	}
	if got := titles(checkHTTPMethods(sc)); !strings.Contains(got, "PUT") {
		t.Errorf("OPTIONS 204 Allow not detected: %s", got)
	}
}

func TestAudit3WPReleaseStatusUserAgent(t *testing.T) {
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.UserAgent()
		fmt.Fprint(w, `{"6.8.1":"latest"}`)
	}))
	defer srv.Close()
	old := wpStableCheckURL
	wpStableCheckURL = srv.URL
	defer func() { wpStableCheckURL = old }()
	if st := wpReleaseStatus("6.8.1", 2*time.Second); st != "latest" {
		t.Fatalf("status = %q", st)
	}
	if ua != "wpguard/"+version {
		t.Errorf("User-Agent = %q, want wpguard/%s", ua, version)
	}
}

func TestAudit3TLSWeakVersionSupportProbe(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	sc, err := NewScanner(srv.URL, 2*time.Second, "wpguard/test", true, "")
	if err != nil {
		t.Fatal(err)
	}
	got := titles(checkTLS(sc))
	if !strings.Contains(got, "TLS 1.0") && !strings.Contains(got, "TLS 1.1") {
		t.Errorf("server accepting old TLS must be flagged even when 1.3 negotiates: %s", got)
	}
}

func TestAudit3NoGoroutineLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>hello</html>")
	}))
	defer srv.Close()
	opts := scanOptions{timeout: time.Second, userAgent: "wpguard/test"}
	scanTarget(srv.URL, opts) // warm up
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		scanTarget(srv.URL, opts)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("goroutines grew: before %d after %d", before, runtime.NumGoroutine())
}
