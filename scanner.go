package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// maxBody caps how much of a response we read: findings only need the
// head of a page, and a huge body must never blow up memory.
const maxBody = 1 << 20 // 1 MiB

// Scanner holds the shared HTTP clients and the normalized target.
type Scanner struct {
	client      *http.Client
	noRedirect  *http.Client // same setup, but never follows redirects (open-redirect check)
	base        string       // e.g. https://example.com or https://example.com/blog (no trailing slash)
	host        string       // hostname only, for TLS ServerName
	dialAddr    string       // hostname:port, for the TLS inspection dials
	timeout     time.Duration
	userAgent   string
	authUser    string // empty = no basic auth
	authPass    string
	wpscanKey   string        // empty = vuln-db check stays silent
	requests    int64         // HTTP requests sent via doFetch (atomic)
	basePath    string        // path prefix of base, "" or "/blog"
	origHost    string        // host:port of the target as given
	origPrivate bool          // target itself is loopback/private (lab scan)
	soft404Body string        // body of a random nonexistent path, when it answers 200
	sem         chan struct{} // caps concurrent requests to one host
	blockedHits int64         // WAF/rate-limit answers on non-home paths (atomic)
}

// Check is one named test. It returns zero or more findings.
type Check struct {
	Name string
	Run  func(s *Scanner) []Finding
}

// allChecks is the registry. To add a check, write a function in
// checks.go and add one line here.
var allChecks = []Check{
	{Name: "security-headers", Run: checkSecurityHeaders},
	{Name: "wp-version", Run: checkWPVersion},
	{Name: "outdated-wp", Run: checkOutdatedWP},
	{Name: "plugins-themes", Run: checkPluginsThemes},
	{Name: "exposed-files", Run: checkExposedFiles},
	{Name: "install-leftover", Run: checkInstallLeftover},
	{Name: "directory-listing", Run: checkDirectoryListing},
	{Name: "user-enumeration", Run: checkUserEnumeration},
	{Name: "xmlrpc", Run: checkXMLRPC},
	{Name: "tls", Run: checkTLS},
	{Name: "cookies", Run: checkCookies},
	{Name: "server-info", Run: checkServerInfo},
	{Name: "wp-json-info", Run: checkWPJSONInfo},
	{Name: "login-exposure", Run: checkLoginExposure},
	{Name: "registration-open", Run: checkRegistrationOpen},
	{Name: "http-methods", Run: checkHTTPMethods},
	{Name: "robots", Run: checkRobots},
	{Name: "error-logs", Run: checkErrorLogs},
	{Name: "backup-artifacts", Run: checkBackupArtifacts},
	{Name: "config-files", Run: checkConfigFiles},
	{Name: "secrets-in-source", Run: checkSecretsInSource},
	{Name: "php-errors", Run: checkPHPErrors},
	{Name: "cors-misconfig", Run: checkCORS},
	{Name: "graphql-introspection", Run: checkGraphQL},
	{Name: "server-status", Run: checkServerStatus},
	{Name: "wp-cron", Run: checkWPCron},
	{Name: "open-redirect", Run: checkOpenRedirect},
	{Name: "sitemap-leaks", Run: checkSitemapLeaks},
	{Name: "vuln-db", Run: checkVulnDB},
}

// NewScanner validates the target and builds an HTTP client.
// auth is an optional "user:pass" pair for HTTP basic auth (for lab
// sites behind a password gate); "" disables it. Credentials embedded
// in the URL (https://user:pass@host) are used the same way when auth
// is empty, and never kept in the base URL, so they cannot leak into
// reports. A path in the URL is kept: WordPress installed in a
// subdirectory (example.com/blog) is scanned under that prefix.
func NewScanner(rawURL string, timeout time.Duration, userAgent string, insecure bool, auth string) (*Scanner, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("bad URL %q: need something like https://example.com", sanitizeTarget(rawURL))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q: use http or https", u.Scheme)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad port %q in target URL", p)
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second // a zero timeout would hang forever
	}
	// Unicode domains (Persian/Arabic) must reach DNS, HTTP and TLS
	// in punycode form.
	if ascii := toASCIIHost(u.Hostname()); ascii != u.Hostname() {
		if p := u.Port(); p != "" {
			u.Host = net.JoinHostPort(ascii, p)
		} else {
			u.Host = ascii
		}
	}
	base := scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
	origPrivate := hostIsPrivate(u.Hostname(), timeout)
	userAgent = sanitizeUserAgent(userAgent)
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   4,
		// A hostile server must not exhaust memory with giant
		// headers across 29 parallel checks.
		MaxResponseHeaderBytes: 1 << 20,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			// Never forward basic-auth credentials to a different
			// host or port, or down from HTTPS to HTTP. Go only
			// strips Authorization for unrelated domains, which
			// would still leak it to subdomains and other ports.
			if req.URL.Host != via[0].URL.Host ||
				(via[0].URL.Scheme == "https" && req.URL.Scheme == "http") {
				req.Header.Del("Authorization")
			}
			// A scanned site must not bounce the scanner into the
			// user's own network: redirects from a public target to
			// a loopback/private address are refused. Lab targets
			// that are private themselves may redirect freely.
			if !origPrivate && req.URL.Host != via[0].URL.Host &&
				hostIsPrivate(req.URL.Hostname(), timeout) {
				return fmt.Errorf("blocked redirect to private address %s", req.URL.Host)
			}
			return nil
		},
	}
	// noRedirect shares the transport but stops at the first response,
	// so checks can inspect the Location header of a redirect instead
	// of following it.
	noRedirect := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	sc := &Scanner{
		client: client, noRedirect: noRedirect, base: base,
		host: u.Hostname(), dialAddr: net.JoinHostPort(u.Hostname(), port),
		timeout: timeout, userAgent: userAgent,
		basePath: strings.TrimRight(u.EscapedPath(), "/"),
		origHost: u.Host, origPrivate: origPrivate,
		// Checks run in parallel and several fan out further;
		// without a cap one scan could open ~100 connections to a
		// small shared host at once and trip its WAF or backlog.
		sem: make(chan struct{}, 16),
	}
	if auth != "" {
		if i := strings.Index(auth, ":"); i >= 0 {
			sc.authUser, sc.authPass = auth[:i], auth[i+1:]
		} else {
			sc.authUser = auth
		}
	} else if u.User != nil {
		sc.authUser = u.User.Username()
		sc.authPass, _ = u.User.Password()
	}
	return sc, nil
}

// sanitizeUserAgent strips control characters (a CRLF in the flag
// would otherwise make every request fail header validation) and
// caps the length.
func sanitizeUserAgent(ua string) string {
	ua = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, ua)
	if len(ua) > 200 {
		ua = ua[:200]
	}
	if strings.TrimSpace(ua) == "" {
		return "wpguard/" + version
	}
	return ua
}

// isPrivateIP reports whether ip is loopback, private, link-local
// or unspecified: addresses a public site must never redirect a
// scanner into.
func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// hostIsPrivate resolves host and reports whether it points at a
// private address. Unresolvable hosts return false: the request
// itself will fail with the real DNS error.
func hostIsPrivate(host string, timeout time.Duration) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	if timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if isPrivateIP(a.IP) {
			return true
		}
	}
	return false
}

// primeSoft404 learns what this site answers for a path that cannot
// exist. Many WordPress installs (and WAFs) answer 200 with the
// homepage for every unknown path; without this baseline every
// file-exposure check would fire on that page. Called once before
// the checks run.
func (s *Scanner) primeSoft404() {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return
	}
	status, _, body, err := s.fetchNoFollow("/wpguard-notfound-" + hex.EncodeToString(b[:]))
	if err == nil && status == 200 && body != "" {
		s.soft404Body = body
		return
	}
	if status >= 300 && status < 400 {
		// Unknown paths redirect (usually home): the homepage body
		// is the soft-404 body.
		if _, _, home, _, err := s.fetch("/"); err == nil {
			s.soft404Body = home
		}
	}
}

// sanitizeTarget returns the target as it may appear in reports: no
// embedded credentials, query string or fragment.
func sanitizeTarget(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		// Unparseable: still cut anything that looks like userinfo.
		if i := strings.LastIndex(raw, "@"); i >= 0 {
			if j := strings.Index(raw, "://"); j >= 0 && j < i {
				return raw[:j+3] + raw[i+1:]
			}
		}
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.Scheme = strings.ToLower(u.Scheme)
	return strings.TrimRight(u.String(), "/")
}

// blockPageMarkers are phrases WAF/CDN block pages carry. A 403
// whose body has one of these is a block, not the site answering.
var blockPageMarkers = []string{
	"attention required", "verify you are human", "security check",
	"access denied", "request blocked", "cloudflare", "ddos-guard",
	"sucuri", "wordfence", "captcha", "bot detection",
}

func looksLikeBlockPage(body string) bool {
	lower := strings.ToLower(body)
	for _, m := range blockPageMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// BlockedHits returns how many WAF/rate-limit answers were seen on
// non-home paths during the scan.
func (s *Scanner) BlockedHits() int64 {
	return atomic.LoadInt64(&s.blockedHits)
}

// Requests returns how many HTTP requests this scanner has sent.
func (s *Scanner) Requests() int64 {
	return atomic.LoadInt64(&s.requests)
}

// fetch GETs path (relative to base) and returns the status code,
// response headers, body (capped at maxBody), final URL after
// redirects, and any transport error.
func (s *Scanner) fetch(path string) (int, http.Header, string, string, error) {
	return s.fetchMethod("GET", path)
}

// fetchMethod is fetch with an explicit HTTP method. Only safe,
// read-only methods are used (GET, OPTIONS and TRACE for the
// http-methods check, which never change server state).
func (s *Scanner) fetchMethod(method, path string) (int, http.Header, string, string, error) {
	return s.fetchMethodHeaders(method, path, nil)
}

// fetchMethodHeaders is fetchMethod with extra request headers, e.g.
// Origin for the CORS check.
func (s *Scanner) fetchMethodHeaders(method, path string, extraHeaders map[string]string) (int, http.Header, string, string, error) {
	return s.doFetch(s.client, method, path, extraHeaders)
}

// fetchNoFollow GETs path without following redirects, so a check can
// inspect the first response's Location header (open-redirect check).
func (s *Scanner) fetchNoFollow(path string) (int, http.Header, string, error) {
	status, hdr, body, _, err := s.doFetch(s.noRedirect, "GET", path, nil)
	return status, hdr, body, err
}

// doFetch sends one request through the given client and returns the
// status code, response headers, body (capped at maxBody), final URL
// after redirects, and any transport error.
func (s *Scanner) doFetch(client *http.Client, method, path string, extraHeaders map[string]string) (int, http.Header, string, string, error) {
	req, err := http.NewRequest(method, s.base+path, nil)
	if err != nil {
		return 0, nil, "", "", err
	}
	req.Header.Set("User-Agent", s.userAgent)
	if s.authUser != "" {
		req.SetBasicAuth(s.authUser, s.authPass)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	atomic.AddInt64(&s.requests, 1)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	// A WAF that lets the homepage through but blocks the sensitive
	// paths would make file checks silently pass. Count those block
	// answers so the report can say the scan was incomplete. A plain
	// 403 on a sensitive file is normal hardening, so it only counts
	// with a block-page marker; 429/503 always count.
	if path != "/" && path != "" {
		switch resp.StatusCode {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			atomic.AddInt64(&s.blockedHits, 1)
		case http.StatusForbidden:
			if looksLikeBlockPage(string(body)) {
				atomic.AddInt64(&s.blockedHits, 1)
			}
		}
	}
	final := resp.Request.URL
	final.User = nil // a redirect must not leak credentials into reports
	if err != nil {
		return resp.StatusCode, resp.Header, "", final.String(), err
	}
	status := resp.StatusCode
	if client == s.client && status == 200 {
		reqPath := path
		if i := strings.IndexAny(reqPath, "?#"); i >= 0 {
			reqPath = reqPath[:i]
		}
		if reqPath != "/" && reqPath != "" {
			// Soft 404: the site redirected a file path back to
			// its homepage, or answered with the exact body it
			// gives for nonexistent paths. Either way the file
			// is not really there.
			finalPath := strings.TrimRight(final.EscapedPath(), "/")
			if finalPath == s.basePath || (s.soft404Body != "" && string(body) == s.soft404Body) {
				status = http.StatusNotFound
			}
		}
	}
	return status, resp.Header, string(body), final.String(), nil
}
