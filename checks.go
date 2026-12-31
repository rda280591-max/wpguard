package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// All checks in this file are passive: plain GET requests, no login
// attempts, no exploitation. They only read what the site already
// serves to any visitor.

// ---------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------

func checkSecurityHeaders(s *Scanner) []Finding {
	status, hdr, _, finalURL, err := s.fetch("/")
	if err != nil || status == 0 {
		return nil
	}
	want := []struct {
		header string
		sev    string
		why    string
		fix    string
	}{
		{"Strict-Transport-Security", SevMedium, "HSTS missing: browsers will still accept plain-HTTP connections (downgrade risk).", "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains (only after confirming HTTPS works site-wide)."},
		{"Content-Security-Policy", SevLow, "CSP missing: one fewer layer against XSS and injected content.", "Send a Content-Security-Policy header, starting with default-src 'self' and relaxing only what the site needs."},
		{"X-Frame-Options", SevLow, "X-Frame-Options missing: pages can be framed by other sites (clickjacking).", "Send: X-Frame-Options: SAMEORIGIN (or DENY when the site is never framed)."},
		{"X-Content-Type-Options", SevLow, "X-Content-Type-Options missing: browsers may MIME-sniff responses.", "Send: X-Content-Type-Options: nosniff."},
		{"Referrer-Policy", SevInfo, "Referrer-Policy missing: referrer leakage is not limited.", "Send: Referrer-Policy: no-referrer-when-downgrade (or stricter)."},
		{"Permissions-Policy", SevInfo, "Permissions-Policy missing: browser features are not restricted.", "Send a Permissions-Policy header disabling unused features, e.g. camera=(), microphone=(), geolocation=()."},
	}
	isHTTPS := strings.HasPrefix(s.base, "https://") || strings.HasPrefix(finalURL, "https://")
	csp := hdr.Get("Content-Security-Policy")
	var out []Finding
	for _, w := range want {
		if w.header == "Strict-Transport-Security" && !isHTTPS {
			continue // HSTS only applies to HTTPS sites.
		}
		if w.header == "X-Frame-Options" && strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			continue // CSP frame-ancestors is the modern replacement.
		}
		if hdr.Get(w.header) == "" {
			out = append(out, Finding{
				Check:       "security-headers",
				Severity:    w.sev,
				Title:       "Missing header: " + w.header,
				Detail:      w.why,
				Remediation: w.fix,
				References:  []string{"https://owasp.org/www-project-secure-headers/"},
				URL:         finalURL,
			})
		}
	}
	// Present but invalid values protect nobody.
	if xfo := hdr.Get("X-Frame-Options"); xfo != "" &&
		!strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		v := strings.ToUpper(strings.TrimSpace(xfo))
		if v != "DENY" && v != "SAMEORIGIN" && !strings.HasPrefix(v, "ALLOW-FROM") {
			out = append(out, Finding{
				Check: "security-headers", Severity: SevLow,
				Title:       "X-Frame-Options has an invalid value: " + xfo,
				Detail:      "Browsers ignore an X-Frame-Options value they do not recognize, so framing protection is off.",
				Remediation: "Send: X-Frame-Options: SAMEORIGIN (or a CSP frame-ancestors directive).",
				References:  []string{"https://owasp.org/www-project-secure-headers/"},
				URL:         finalURL, Evidence: "X-Frame-Options: " + xfo,
			})
		}
	}
	if xcto := hdr.Get("X-Content-Type-Options"); xcto != "" &&
		!strings.EqualFold(strings.TrimSpace(xcto), "nosniff") {
		out = append(out, Finding{
			Check: "security-headers", Severity: SevLow,
			Title:       "X-Content-Type-Options has an invalid value: " + xcto,
			Detail:      "The only value browsers honor is nosniff; anything else is ignored.",
			Remediation: "Send: X-Content-Type-Options: nosniff.",
			References:  []string{"https://owasp.org/www-project-secure-headers/"},
			URL:         finalURL, Evidence: "X-Content-Type-Options: " + xcto,
		})
	}
	// HSTS is present: check that its value is actually strong. A
	// short max-age or a missing includeSubDomains weakens it.
	if isHTTPS {
		if hsts := hdr.Get("Strict-Transport-Security"); hsts != "" {
			out = append(out, hstsValueFindings(hsts, finalURL)...)
		}
	}
	// Duplicate security headers with different values (a common
	// reverse-proxy accident) make browsers apply only one of them,
	// or ignore the header entirely.
	for _, name := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security"} {
		vals := hdr.Values(name)
		distinct := map[string]bool{}
		for _, v := range vals {
			distinct[strings.TrimSpace(v)] = true
		}
		if len(distinct) > 1 {
			out = append(out, Finding{
				Check: "security-headers", Severity: SevLow,
				Title:       "Duplicate " + name + " headers with different values",
				Detail:      "The response carries the header more than once with conflicting values, usually a web server and a reverse proxy both setting it. Browsers may honor only the first or ignore it.",
				Remediation: "Send " + name + " exactly once, from one layer only.",
				References:  []string{"https://owasp.org/www-project-secure-headers/"},
				URL:         finalURL, Evidence: name + ": " + strings.Join(vals, " | "),
			})
		}
	}
	// The login page is the one page that must never be framed, and
	// it often misses headers the homepage has (different vhost or
	// plugin rules). Check it directly when it is reachable.
	if status, lhdr, lbody, lfinal, err := s.fetch("/wp-login.php"); err == nil && status == 200 &&
		strings.Contains(lbody, "loginform") {
		lcsp := strings.ToLower(lhdr.Get("Content-Security-Policy"))
		if lhdr.Get("X-Frame-Options") == "" && !strings.Contains(lcsp, "frame-ancestors") {
			out = append(out, Finding{
				Check: "security-headers", Severity: SevMedium,
				Title:       "Login page can be framed (no X-Frame-Options or CSP frame-ancestors)",
				Detail:      "wp-login.php sends no framing protection, so another site can embed it and trick admins into typing credentials into the framed page (clickjacking).",
				Remediation: "Send X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self') on wp-login.php too, not only on the homepage.",
				References:  []string{"https://owasp.org/www-project-secure-headers/"},
				URL:         lfinal,
			})
		}
		if isHTTPS && hdr.Get("Strict-Transport-Security") != "" &&
			lhdr.Get("Strict-Transport-Security") == "" {
			out = append(out, Finding{
				Check: "security-headers", Severity: SevLow,
				Title:       "Login page misses the HSTS header the homepage sends",
				Detail:      "The homepage sends Strict-Transport-Security but wp-login.php does not, so the login page can still be reached over plain HTTP on a first visit.",
				Remediation: "Send the same Strict-Transport-Security header on every response, including wp-login.php.",
				References:  []string{"https://owasp.org/www-project-secure-headers/"},
				URL:         lfinal,
			})
		}
	}
	return out
}

// hstsMaxAgeRe extracts the max-age value from an HSTS header.
var hstsMaxAgeRe = regexp.MustCompile(`(?i)max-age\s*=\s*(\d+)`)

// hstsValueFindings flags a weak HSTS value: max-age under 6 months,
// or a missing includeSubDomains directive.
func hstsValueFindings(hsts, url string) []Finding {
	var out []Finding
	m := hstsMaxAgeRe.FindStringSubmatch(hsts)
	if m == nil {
		// No parseable max-age: browsers ignore the whole header.
		out = append(out, Finding{
			Check:       "security-headers",
			Severity:    SevMedium,
			Title:       "HSTS header has no valid max-age",
			Detail:      "Without a numeric max-age, browsers ignore the Strict-Transport-Security header completely.",
			Remediation: "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			References:  []string{"https://owasp.org/www-project-secure-headers/"},
			URL:         url,
			Evidence:    "Strict-Transport-Security: " + hsts,
		})
	} else if age, err := strconv.ParseUint(m[1], 10, 64); err != nil {
		out = append(out, Finding{
			Check:       "security-headers",
			Severity:    SevMedium,
			Title:       "HSTS max-age is not a valid number",
			Detail:      "An unparseable max-age makes browsers ignore the Strict-Transport-Security header completely.",
			Remediation: "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			References:  []string{"https://owasp.org/www-project-secure-headers/"},
			URL:         url,
			Evidence:    "Strict-Transport-Security: " + hsts,
		})
	} else if age < 15552000 {
		out = append(out, Finding{
			Check:       "security-headers",
			Severity:    SevLow,
			Title:       fmt.Sprintf("HSTS max-age is too short: %d seconds", age),
			Detail:      "A short max-age means browsers forget the HTTPS-only rule quickly; use at least 6 months (15552000).",
			Remediation: "Send: Strict-Transport-Security: max-age=31536000; includeSubDomains.",
			References:  []string{"https://owasp.org/www-project-secure-headers/"},
			URL:         url,
			Evidence:    "Strict-Transport-Security: " + hsts,
		})
	}
	if !strings.Contains(strings.ToLower(hsts), "includesubdomains") {
		out = append(out, Finding{
			Check:       "security-headers",
			Severity:    SevInfo,
			Title:       "HSTS without includeSubDomains",
			Detail:      "Subdomains are not covered by the HTTPS-only rule.",
			Remediation: "Add includeSubDomains to the HSTS header (only when every subdomain works over HTTPS).",
			References:  []string{"https://owasp.org/www-project-secure-headers/"},
			URL:         url,
			Evidence:    "Strict-Transport-Security: " + hsts,
		})
	}
	return out
}

// ---------------------------------------------------------------------
// WordPress version disclosure
// ---------------------------------------------------------------------

var (
	generatorTagRe  = regexp.MustCompile(`(?i)<meta[^>]*name=["']generator["'][^>]*>`)
	wpVersionRe     = regexp.MustCompile(`(?i)WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	readmeVersionRe = regexp.MustCompile(`(?i)version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	// feedVersionRe matches the RSS generator: <generator>https://wordpress.org/?v=6.8.1</generator>
	feedVersionRe = regexp.MustCompile(`(?i)wordpress\.org/\?v=([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	// assetVersionRe matches core asset URLs: /wp-includes/...?ver=6.8.1
	assetVersionRe = regexp.MustCompile(`(?i)wp-includes/[^"'\s<>]*[?&]ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

// wpVersionFromGenerator extracts the WordPress version from a
// <meta name="generator"> tag, or "" when there is none.
func wpVersionFromGenerator(body string) string {
	tag := generatorTagRe.FindString(body)
	if tag == "" {
		return ""
	}
	m := wpVersionRe.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return m[1]
}

// wpVersionFromReadme extracts the version from a real readme.html.
// A soft-404 homepage that merely mentions WordPress and some other
// "Version x.y" must not count, so the version has to sit right after
// the WordPress heading the real file carries.
var readmeHeadingRe = regexp.MustCompile(`(?is)>\s*WordPress\s*</h1>.{0,200}?Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

func wpVersionFromReadme(body string) string {
	if m := readmeHeadingRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	if strings.Contains(body, "Semantic Personal Publishing Platform") {
		if m := readmeVersionRe.FindStringSubmatch(body); m != nil {
			return m[1]
		}
	}
	return ""
}

func checkWPVersion(s *Scanner) []Finding {
	var out []Finding
	if _, _, body, finalURL, err := s.fetch("/"); err == nil {
		if v := wpVersionFromGenerator(body); v != "" {
			out = append(out, Finding{
				Check:       "wp-version",
				Severity:    SevLow,
				Title:       "WordPress version disclosed in generator meta tag: " + v,
				Detail:      "Version disclosure helps attackers target known vulnerabilities for this release.",
				Remediation: "Remove the generator tag (remove_action('wp_head', 'wp_generator')) or hide the version with a hardening plugin.",
				URL:         finalURL,
				Evidence:    generatorTagRe.FindString(body),
			})
		}
		if m := assetVersionRe.FindStringSubmatch(body); m != nil {
			out = append(out, Finding{
				Check:       "wp-version",
				Severity:    SevLow,
				Title:       "WordPress version disclosed in core asset URLs: " + m[1],
				Detail:      "Core scripts and styles carry ?ver= with the WordPress version, which leaks the release even when the generator tag is hidden.",
				Remediation: "Strip the version query string from enqueued assets, or hide the version with a hardening plugin.",
				URL:         finalURL,
				Evidence:    "ver=" + m[1],
			})
		}
	}
	if status, _, body, finalURL, err := s.fetch("/readme.html"); err == nil && status == 200 && strings.Contains(strings.ToLower(body), "wordpress") {
		if v := wpVersionFromReadme(body); v != "" {
			m := []string{"", v}
			out = append(out, Finding{
				Check:       "wp-version",
				Severity:    SevLow,
				Title:       "readme.html exposes WordPress version: " + m[1],
				Detail:      "readme.html is a default WordPress file; remove it or block it.",
				Remediation: "Delete readme.html from the site root, or block it in the web server config.",
				URL:         finalURL,
			})
		} else {
			out = append(out, Finding{
				Check:       "wp-version",
				Severity:    SevInfo,
				Title:       "readme.html is publicly reachable",
				Detail:      "Confirms the site runs WordPress and aids fingerprinting; safe to remove or block.",
				Remediation: "Delete readme.html from the site root, or block it in the web server config.",
				URL:         finalURL,
			})
		}
	}
	if status, _, body, finalURL, err := s.fetch("/feed/"); err == nil && status == 200 {
		if v := wpVersionFromFeed(body); v != "" {
			out = append(out, Finding{
				Check:       "wp-version",
				Severity:    SevLow,
				Title:       "WordPress version disclosed in RSS feed generator: " + v,
				Detail:      "The RSS feed's <generator> tag carries the WordPress version, leaking the release even when the homepage is clean.",
				Remediation: "Remove the version from the feed generator (add_filter('the_generator', '__return_empty_string')) or hide the version with a hardening plugin.",
				URL:         finalURL,
				Evidence:    feedVersionRe.FindString(body),
			})
		}
	}
	return out
}

// wpVersionFromFeed extracts the WordPress version from an RSS feed
// <generator> tag, or "" when there is none.
func wpVersionFromFeed(body string) string {
	m := feedVersionRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// ---------------------------------------------------------------------
// Exposed sensitive files
// ---------------------------------------------------------------------

// marker is a substring that must appear in the body before a 200
// counts as a finding. It guards against "soft 404" pages that return
// 200 with unrelated content (e.g. an empty wp-config.php that PHP
// executed normally returns 200 with an empty body, not a leak).
// contentType, when set, must appear in the response Content-Type
// instead of (or in addition to) the marker; it is used for binary
// files such as archives, where no text marker exists.
var sensitiveFiles = []struct {
	path        string
	severity    string
	title       string
	detail      string
	fix         string
	marker      string
	contentType string
}{
	{"/wp-config.php", SevCritical, "wp-config.php served with content", "Database credentials may be exposed. This is usually a server misconfiguration.", "Fix the server so .php files are executed, never served as text; move wp-config.php one directory above the web root when possible.", "<?php", ""},
	{"/wp-config.php.bak", SevCritical, "wp-config.php.bak is downloadable", "A backup of wp-config.php is served as plain text, including database credentials.", "Delete the backup file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php~", SevCritical, "wp-config.php~ editor backup is downloadable", "An editor backup of wp-config.php is served as plain text, including database credentials.", "Delete the backup file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php.save", SevCritical, "wp-config.php.save is downloadable", "A saved copy of wp-config.php is served as plain text, including database credentials.", "Delete the backup file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php.old", SevCritical, "wp-config.php.old is downloadable", "An old copy of wp-config.php is served as plain text, including database credentials.", "Delete the backup file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.bak", SevCritical, "wp-config.bak is downloadable", "A backup of wp-config.php is served as plain text, including database credentials.", "Delete the backup file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php.txt", SevCritical, "wp-config.php.txt is downloadable", "A text copy of wp-config.php is served as plain text, including database credentials.", "Delete the copy from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php.swp", SevCritical, "wp-config.php.swp editor swap file is downloadable", "A Vim swap file of wp-config.php is served, including database credentials.", "Delete the swap file from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/wp-config.php.orig", SevCritical, "wp-config.php.orig is downloadable", "An .orig copy of wp-config.php is served as plain text, including database credentials.", "Delete the copy from the web root and rotate the exposed database credentials.", "DB_NAME", ""},
	{"/.git/HEAD", SevHigh, ".git directory is exposed", "Source code and history may be recoverable from the exposed repository.", "Block .git from web access, or move the repository outside the web root.", "ref:", ""},
	{"/.git/config", SevHigh, ".git/config is exposed", "Confirms an exposed .git directory; repository contents may be recoverable.", "Block .git from web access, or move the repository outside the web root.", "[core]", ""},
	{"/.svn/entries", SevHigh, ".svn directory is exposed", "Source code may be recoverable from the exposed Subversion metadata.", "Block .svn from web access, or move the checkout outside the web root.", "\ndir\n", ""},
	{"/.env", SevHigh, ".env file is publicly readable", "Environment files often hold secrets and credentials.", "Block .env from web access and rotate every secret it contained.", "DB_|APP_KEY|APP_SECRET|SECRET_KEY|AWS_SECRET|PASSWORD=", ""},
	{"/.env.local", SevHigh, ".env.local file is publicly readable", "Environment files often hold secrets and credentials.", "Block .env files from web access and rotate every secret they contained.", "DB_|APP_KEY|APP_SECRET|SECRET_KEY|AWS_SECRET|PASSWORD=", ""},
	{"/database.sql", SevHigh, "database.sql dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/backup.sql", SevHigh, "backup.sql dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/db.sql", SevHigh, "db.sql dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/backup.zip", SevHigh, "backup.zip archive is downloadable", "A backup archive is served to anyone who asks.", "Delete the archive from the web root; store backups outside the web root.", "", "zip"},
	{"/phpinfo.php", SevMedium, "phpinfo() output is public", "phpinfo exposes PHP and server configuration details that help attackers target the site.", "Delete the phpinfo script; never leave it on a production site.", "PHP Version", ""},
	{"/wp-content/debug.log", SevMedium, "debug.log is publicly readable", "WordPress debug logs may leak paths, queries and stack traces.", "Disable WP_DEBUG_LOG on production, or block debug.log from web access.", "PHP Warning:|PHP Fatal error:|PHP Notice:|PHP Deprecated:|Stack trace:|WordPress database error", ""},
	{"/license.txt", SevInfo, "license.txt reachable (WordPress fingerprint)", "Confirms the site runs WordPress; harmless alone.", "No action required; optionally delete license.txt to reduce fingerprinting.", "WordPress - Web publishing|GNU GENERAL PUBLIC LICENSE", ""},
}

// parallelMap runs fn(0..n-1) concurrently and returns results in
// index order. File-list checks use it so a slow server costs one
// request time, not twenty-one in a row.
func parallelMap(n int, fn func(i int) []Finding) [][]Finding {
	out := make([][]Finding, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i] = fn(i)
		}(i)
	}
	wg.Wait()
	return out
}

func flatten(parts [][]Finding) []Finding {
	var out []Finding
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// bodyHasMarker reports whether body contains any of the
// "|"-separated marker alternatives.
func bodyHasMarker(body, marker string) bool {
	for _, m := range strings.Split(marker, "|") {
		if m != "" && strings.Contains(body, m) {
			return true
		}
	}
	return false
}

// servedAtPath reports whether the final URL still points at the
// requested path (allowing a trailing-slash difference, or extra
// path below it such as /phpmyadmin/index.php). A file path that
// redirects to a generic 404 or article page is not an exposed file,
// however dynamic that page's body is.
func (s *Scanner) servedAtPath(finalURL, path string) bool {
	u, err := url.Parse(finalURL)
	if err != nil {
		return false
	}
	final := strings.TrimRight(u.EscapedPath(), "/")
	want := strings.TrimRight(s.basePath+path, "/")
	return final == want || strings.HasPrefix(final, want+"/")
}

func checkExposedFiles(s *Scanner) []Finding {
	return flatten(parallelMap(len(sensitiveFiles), func(i int) []Finding {
		f := sensitiveFiles[i]
		status, hdr, body, finalURL, err := s.fetch(f.path)
		if err != nil || status != 200 || !s.servedAtPath(finalURL, f.path) {
			return nil
		}
		if f.marker != "" && !bodyHasMarker(body, f.marker) {
			return nil
		}
		if f.contentType != "" && !strings.Contains(hdr.Get("Content-Type"), f.contentType) {
			return nil
		}
		return []Finding{{
			Check:       "exposed-files",
			Severity:    f.severity,
			Title:       f.title,
			Detail:      f.detail,
			Remediation: f.fix,
			References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
			URL:         finalURL,
		}}
	}))
}

// ---------------------------------------------------------------------
// Directory listing
// ---------------------------------------------------------------------

var dirListingRe = regexp.MustCompile(`(?i)<title>\s*(Index of|Directory listing for)`)

func checkDirectoryListing(s *Scanner) []Finding {
	paths := []string{"/wp-content/uploads/", "/wp-content/", "/wp-includes/", "/wp-content/plugins/", "/wp-content/themes/", "/wp-content/cache/", "/backup/", "/wp-content/updraft/", "/wp-content/backups/"}
	parts := parallelMap(len(paths), func(i int) []Finding {
		p := paths[i]
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 || !dirListingRe.MatchString(body) {
			return nil
		}
		return []Finding{{
			Check:       "directory-listing",
			Severity:    SevMedium,
			Title:       "Directory listing is enabled: " + p,
			Detail:      "Anyone can browse the file names in this directory.",
			Remediation: "Disable listings (Options -Indexes in .htaccess, autoindex off in nginx) or drop an empty index.php/html in each directory.",
			URL:         finalURL,
		}}
	})
	for _, part := range parts {
		if len(part) > 0 {
			return part
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// User enumeration
// ---------------------------------------------------------------------

func checkUserEnumeration(s *Scanner) []Finding {
	var out []Finding
	// ?author=1 redirects to /author/<username>/ on default setups.
	if _, _, _, finalURL, err := s.fetch("/?author=1"); err == nil {
		if slug := authorSlug(finalURL); slug != "" {
			sev := SevLow
			detail := "Usernames are half of a login."
			if slug == "admin" {
				sev = SevMedium
				detail = "The revealed username is 'admin', the first name every brute-force tries."
			}
			out = append(out, Finding{
				Check:       "user-enumeration",
				Severity:    sev,
				Title:       "Author enumeration reveals a username: " + slug,
				Detail:      detail,
				Remediation: "Set display names that differ from login names, and redirect author archives when they are not needed.",
				References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
				URL:         finalURL,
			})
		}
	}
	// The REST API lists users unless restricted.
	if status, _, body, finalURL, err := s.fetch("/wp-json/wp/v2/users"); err == nil && status == 200 && restUsersExposed(body) {
		out = append(out, Finding{
			Check:       "user-enumeration",
			Severity:    SevLow,
			Title:       "REST API exposes the user list",
			Detail:      "/wp-json/wp/v2/users returns usernames to anonymous visitors.",
			Remediation: "Restrict the users endpoint to logged-in users when the site does not need a public author API.",
			References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
			URL:         finalURL,
		})
	}
	return out
}

// authorSlug extracts the username from an /author/<slug>/ URL,
// ignoring any /page/N/ suffix or query string.
func authorSlug(finalURL string) string {
	u, err := url.Parse(finalURL)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i, part := range parts {
		if part == "author" && i+1 < len(parts) {
			slug, err := url.PathUnescape(parts[i+1])
			if err != nil {
				return parts[i+1]
			}
			return slug
		}
	}
	return ""
}

// restUsersExposed reports whether body is a JSON array of user
// objects with slugs, not just an error mentioning the word.
func restUsersExposed(body string) bool {
	var users []struct {
		Slug string `json:"slug"`
	}
	if err := json.Unmarshal([]byte(body), &users); err != nil {
		return false
	}
	for _, u := range users {
		if u.Slug != "" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// XML-RPC
// ---------------------------------------------------------------------

func checkXMLRPC(s *Scanner) []Finding {
	status, _, body, finalURL, err := s.fetch("/xmlrpc.php")
	if err == nil && status == 200 && strings.Contains(body, "XML-RPC server accepts POST requests") {
		return []Finding{{
			Check:       "xmlrpc",
			Severity:    SevLow,
			Title:       "XML-RPC is enabled",
			Detail:      "xmlrpc.php enables brute-force amplification and pingback abuse.",
			Remediation: "Disable XML-RPC (add_filter('xmlrpc_enabled', '__return_false')) when the mobile app and remote publishing are not used.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------

// weakCipherSuites are cipher suites that must never be negotiated:
// 3DES, RC4 and single DES are all broken.
var weakCipherSuites = map[uint16]bool{
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:       true,
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA: true,
	tls.TLS_RSA_WITH_RC4_128_SHA:            true,
	tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:      true,
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:    true,
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}

// isSelfSigned reports whether the certificate signed itself, by
// verifying its signature with its own public key. Comparing issuer
// and subject names alone would also match a CA-issued certificate
// that happens to share the CA's name.
func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func checkTLS(s *Scanner) []Finding {
	if !strings.HasPrefix(s.base, "https://") {
		// HTTP that immediately redirects to HTTPS on the same host
		// is the correct setup, not a plain-HTTP site.
		if status, hdr, _, err := s.fetchNoFollow("/"); err == nil && status >= 300 && status < 400 {
			if loc, perr := url.Parse(hdr.Get("Location")); perr == nil &&
				loc.Scheme == "https" && loc.Hostname() == s.host {
				return []Finding{{
					Check:    "tls",
					Severity: SevInfo,
					Title:    "HTTP redirects to HTTPS",
					Detail:   "Plain HTTP only redirects to the HTTPS version of the site. Scan the https:// address to inspect the certificate itself.",
					URL:      s.base,
				}}
			}
		}
		return []Finding{{
			Check:       "tls",
			Severity:    SevMedium,
			Title:       "Site is served over plain HTTP",
			Detail:      "No TLS: logins and cookies travel in cleartext.",
			Remediation: "Put the site behind HTTPS (e.g. a free Let's Encrypt certificate) and redirect HTTP to HTTPS.",
			URL:         s.base,
		}}
	}
	host := s.dialAddr
	hostname := s.host

	// First dial: skip verification so we can inspect the certificate
	// ourselves even when it is expired or self-signed. It also offers
	// old TLS versions and weak cipher suites on purpose: Go's secure
	// defaults would refuse them before we could see what the server
	// supports, so without this the version/cipher checks below could
	// never fire. Only this inspection dial is permissive; the verify
	// dial further down uses strict defaults.
	var suiteIDs []uint16
	for _, cs := range tls.CipherSuites() {
		suiteIDs = append(suiteIDs, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		suiteIDs = append(suiteIDs, cs.ID)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: s.timeout}, "tcp", host, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suiteIDs,
	})
	if err != nil {
		return []Finding{{
			Check:       "tls",
			Severity:    SevHigh,
			Title:       "TLS handshake failed",
			Detail:      err.Error(),
			Remediation: "Check the TLS configuration and certificate chain on the server.",
			URL:         s.base,
		}}
	}
	defer conn.Close()

	var out []Finding
	cs := conn.ConnectionState()
	if cs.Version < tls.VersionTLS12 {
		out = append(out, Finding{
			Check:       "tls",
			Severity:    SevHigh,
			Title:       "Weak TLS version negotiated: " + tlsVersionName(cs.Version),
			Detail:      "TLS 1.0/1.1 are broken.",
			Remediation: "Disable TLS 1.0/1.1 on the server; require TLS 1.2 or newer.",
			URL:         s.base,
		})
	}
	if weakCipherSuites[cs.CipherSuite] {
		out = append(out, Finding{
			Check:       "tls",
			Severity:    SevHigh,
			Title:       "Weak TLS cipher suite negotiated: " + tls.CipherSuiteName(cs.CipherSuite),
			Detail:      "3DES, RC4 and single-DES ciphers are broken and must not be negotiated.",
			Remediation: "Disable 3DES, RC4 and DES cipher suites on the server; prefer ECDHE + AES-GCM or ChaCha20 suites.",
			URL:         s.base,
		})
	}
	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		now := time.Now()
		if now.Before(cert.NotBefore) {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevHigh,
				Title:       "TLS certificate is not yet valid",
				Detail:      "Valid from " + cert.NotBefore.Format("2006-01-02") + "; visitors get a certificate error until then.",
				Remediation: "Check the server clock and reissue the certificate if its start date is wrong.",
				URL:         s.base,
			})
		}
		if now.After(cert.NotAfter) {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevHigh,
				Title:       "TLS certificate is expired",
				Detail:      "Expired on " + cert.NotAfter.Format("2006-01-02") + ".",
				Remediation: "Renew the certificate and enable auto-renewal.",
				URL:         s.base,
			})
		} else if cert.NotAfter.Sub(now) < 30*24*time.Hour {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevMedium,
				Title:       "TLS certificate expires soon: " + cert.NotAfter.Format("2006-01-02"),
				Detail:      "Renew before it lapses.",
				Remediation: "Renew the certificate and enable auto-renewal.",
				URL:         s.base,
			})
		}
		if isSelfSigned(cert) {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevMedium,
				Title:       "TLS certificate is self-signed",
				Detail:      "Browsers will warn visitors.",
				Remediation: "Use a certificate from a public CA (e.g. Let's Encrypt).",
				URL:         s.base,
			})
		}
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if bits := pub.N.BitLen(); bits < 2048 {
				out = append(out, Finding{
					Check:       "tls",
					Severity:    SevHigh,
					Title:       fmt.Sprintf("TLS certificate uses a weak RSA key: %d bits", bits),
					Detail:      "RSA keys under 2048 bits are too weak for a public certificate.",
					Remediation: "Reissue the certificate with an RSA key of at least 2048 bits (or an ECDSA P-256 key).",
					URL:         s.base,
				})
			}
		case *ecdsa.PublicKey:
			if pub.Curve != nil && pub.Curve.Params() != nil && pub.Curve.Params().BitSize < 256 {
				bits := pub.Curve.Params().BitSize
				out = append(out, Finding{
					Check:       "tls",
					Severity:    SevHigh,
					Title:       fmt.Sprintf("TLS certificate uses a weak EC key: %d-bit curve", bits),
					Detail:      "EC curves under 256 bits are too weak for a public certificate.",
					Remediation: "Reissue the certificate with at least a P-256 curve (or an RSA key of at least 2048 bits).",
					URL:         s.base,
				})
			}
		}
	}

	// An HTTPS homepage that redirects down to plain HTTP throws
	// the encryption away after the first hop.
	if _, _, _, finalURL, err := s.fetch("/"); err == nil && strings.HasPrefix(finalURL, "http://") {
		out = append(out, Finding{
			Check:       "tls",
			Severity:    SevHigh,
			Title:       "HTTPS downgrade redirect to plain HTTP",
			Detail:      "The HTTPS address redirects to " + finalURL + ", so logins and cookies end up in cleartext anyway.",
			Remediation: "Serve the site over HTTPS end to end and redirect HTTP to HTTPS, never the other way.",
			URL:         s.base,
		})
	}

	// Support probes: a server can negotiate TLS 1.3 with us and
	// still accept TLS 1.0 or a weak cipher from an attacker, so
	// offer only the weak options and see if it takes them.
	if weakConn, werr := tls.DialWithDialer(&net.Dialer{Timeout: s.timeout}, "tcp", host, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		CipherSuites:       suiteIDs,
	}); werr == nil {
		negotiated := weakConn.ConnectionState().Version
		weakConn.Close()
		if negotiated < tls.VersionTLS12 && cs.Version >= tls.VersionTLS12 {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevHigh,
				Title:       "Server still accepts " + tlsVersionName(negotiated),
				Detail:      "Modern clients negotiate a strong version, but the server also accepts broken TLS 1.0/1.1, which enables downgrade attacks.",
				Remediation: "Disable TLS 1.0/1.1 on the server; require TLS 1.2 or newer.",
				URL:         s.base,
			})
		}
	}
	var weakIDs []uint16
	for id := range weakCipherSuites {
		weakIDs = append(weakIDs, id)
	}
	if weakConn, werr := tls.DialWithDialer(&net.Dialer{Timeout: s.timeout}, "tcp", host, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		CipherSuites:       weakIDs,
	}); werr == nil {
		suite := weakConn.ConnectionState().CipherSuite
		weakConn.Close()
		if weakCipherSuites[suite] && !weakCipherSuites[cs.CipherSuite] {
			out = append(out, Finding{
				Check:       "tls",
				Severity:    SevHigh,
				Title:       "Server still accepts weak cipher suite: " + tls.CipherSuiteName(suite),
				Detail:      "Modern clients negotiate a strong cipher, but the server also accepts broken 3DES/RC4 suites.",
				Remediation: "Disable 3DES, RC4 and DES cipher suites on the server; prefer ECDHE + AES-GCM or ChaCha20 suites.",
				URL:         s.base,
			})
		}
	}

	// Second dial: does the chain verify against the system roots?
	verifyConn, verr := tls.DialWithDialer(&net.Dialer{Timeout: s.timeout}, "tcp", host, &tls.Config{ServerName: hostname})
	if verr != nil {
		out = append(out, Finding{
			Check:       "tls",
			Severity:    SevMedium,
			Title:       "TLS certificate does not verify",
			Detail:      verr.Error(),
			Remediation: "Fix the certificate chain: correct hostname, unexpired certificate, trusted CA.",
			URL:         s.base,
		})
	} else {
		verifyConn.Close()
	}
	return out
}

// ---------------------------------------------------------------------
// robots.txt
// ---------------------------------------------------------------------

var robotsWPRe = regexp.MustCompile(`(?im)^\s*Disallow:\s*/(wp-admin|wp-includes)`)

func checkRobots(s *Scanner) []Finding {
	status, _, body, finalURL, err := s.fetch("/robots.txt")
	if err == nil && status == 200 && robotsWPRe.MatchString(body) {
		return []Finding{{
			Check:       "robots",
			Severity:    SevInfo,
			Title:       "robots.txt names WordPress paths",
			Detail:      "Helps fingerprint the site as WordPress; harmless alone.",
			Remediation: "No action required; optionally remove WordPress paths from robots.txt to reduce fingerprinting.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// Outdated WordPress
// ---------------------------------------------------------------------

// wpStableCheckURL is a variable (not a constant) so tests can point
// it at a local server instead of the live wordpress.org API.
var wpStableCheckURL = "https://api.wordpress.org/core/stable-check/1.0/"

func checkOutdatedWP(s *Scanner) []Finding {
	version := detectedWPVersion(s)
	if version == "" {
		return nil
	}
	switch wpReleaseStatus(version, s.timeout) {
	case "insecure":
		return []Finding{{
			Check:       "outdated-wp",
			Severity:    SevHigh,
			Title:       "WordPress " + version + " has known security issues",
			Detail:      "This release is flagged insecure by wordpress.org. Update immediately.",
			Remediation: "Back up the site, then update WordPress from Dashboard → Updates to the latest stable release.",
			References:  []string{"https://wordpress.org/download/releases/"},
			URL:         s.base,
		}}
	case "outdated":
		return []Finding{{
			Check:       "outdated-wp",
			Severity:    SevMedium,
			Title:       "WordPress " + version + " is outdated",
			Detail:      "A newer stable release exists. Update to the latest version.",
			Remediation: "Back up the site, then update WordPress from Dashboard → Updates to the latest stable release.",
			References:  []string{"https://wordpress.org/download/releases/"},
			URL:         s.base,
		}}
	}
	return nil
}

// detectedWPVersion returns the WordPress version from the generator
// meta tag, falling back to readme.html and then the RSS feed, or ""
// when none of them discloses a version.
func detectedWPVersion(s *Scanner) string {
	if _, _, body, _, err := s.fetch("/"); err == nil {
		if v := wpVersionFromGenerator(body); v != "" {
			return v
		}
	}
	if status, _, body, _, err := s.fetch("/readme.html"); err == nil && status == 200 {
		if v := wpVersionFromReadme(body); v != "" {
			return v
		}
	}
	if status, _, body, _, err := s.fetch("/feed/"); err == nil && status == 200 {
		if v := wpVersionFromFeed(body); v != "" {
			return v
		}
	}
	return ""
}

// wpReleaseStatus asks the wordpress.org stable-check API for the
// status of one version: "latest", "outdated", "insecure", or "" when
// the API is unreachable or the version is unknown. A two-part
// version ("6.7") matches any patch release in that branch and takes
// the worst status among them.
// The stable-check table is fetched once per process and cached:
// scanning a list of 50 sites must not mean 50 identical API calls
// (or 50 identical timeouts when the API is unreachable).
var wpStatusCache struct {
	sync.Mutex
	url  string
	data map[string]string
}

func wpReleaseStatus(version string, timeout time.Duration) string {
	wpStatusCache.Lock()
	if wpStatusCache.url != wpStableCheckURL {
		wpStatusCache.url = wpStableCheckURL
		wpStatusCache.data = nil
		client := &http.Client{Timeout: timeout, CheckRedirect: sameHostRedirect}
		req, err := http.NewRequest(http.MethodGet, wpStableCheckURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "wpguard/"+toolVersion)
			if resp, err := client.Do(req); err == nil {
				if resp.StatusCode == 200 {
					var data map[string]string
					if json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&data) == nil {
						wpStatusCache.data = data
					}
				}
				resp.Body.Close()
			}
		}
	}
	data := wpStatusCache.data
	wpStatusCache.Unlock()
	if data == nil {
		return ""
	}
	if st, ok := data[version]; ok {
		return st
	}
	worst := ""
	rank := map[string]int{"latest": 0, "outdated": 1, "insecure": 2}
	for v, st := range data {
		if strings.HasPrefix(v, version+".") {
			if worst == "" || rank[st] > rank[worst] {
				worst = st
			}
		}
	}
	return worst
}

// ---------------------------------------------------------------------
// Plugins & themes
// ---------------------------------------------------------------------

var (
	pluginSlugRe = regexp.MustCompile(`(?i)wp-content/plugins/([a-z0-9][a-z0-9._-]*)`)
	themeSlugRe  = regexp.MustCompile(`(?i)wp-content/themes/([a-z0-9][a-z0-9._-]*)`)
)

func checkPluginsThemes(s *Scanner) []Finding {
	_, _, body, finalURL, err := s.fetch("/")
	if err != nil {
		return nil
	}
	var out []Finding
	if slugs := uniqueMatches(pluginSlugRe, body); len(slugs) > 0 {
		out = append(out, Finding{
			Check:       "plugins-themes",
			Severity:    SevInfo,
			Title:       fmt.Sprintf("Plugins detected (%d): %s", len(slugs), joinSlugs(slugs)),
			Detail:      "Plugin slugs leak via asset URLs on the homepage. Versions (from readme.txt, falling back to asset ?ver= parameters): " + describePluginVersions(s, slugs, body) + ".",
			Remediation: "Keep every plugin updated, remove unused ones, and block readme.txt files from public access.",
			URL:         finalURL,
		})
	}
	if slugs := uniqueMatches(themeSlugRe, body); len(slugs) > 0 {
		out = append(out, Finding{
			Check:       "plugins-themes",
			Severity:    SevInfo,
			Title:       fmt.Sprintf("Themes detected (%d): %s", len(slugs), joinSlugs(slugs)),
			Detail:      "Theme slugs leak via asset URLs on the homepage. Versions (from style.css, falling back to asset ?ver= parameters): " + describeThemeVersions(s, slugs, body) + ".",
			Remediation: "Keep the theme updated and remove unused themes.",
			URL:         finalURL,
		})
	}
	return out
}

var (
	stableTagRe    = regexp.MustCompile(`(?im)^Stable tag:\s*([0-9][^\s]*)`)
	styleVersionRe = regexp.MustCompile(`(?im)^Version:\s*([0-9][^\s]*)`)
)

// versionFromAsset looks for a ?ver= parameter on an asset URL for one
// plugin or theme slug in the homepage HTML, e.g.
// /wp-content/plugins/akismet/akismet.js?ver=5.3.2, or "" when the
// slug has no versioned asset on the page.
func versionFromAsset(body, kind, slug string) string {
	re := regexp.MustCompile(`wp-content/` + kind + `/` + regexp.QuoteMeta(slug) + `/[^"'\s<>]*[?&]ver=([0-9][^"'\s&<>]*)`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// describePluginVersions looks up the Stable tag in each detected
// plugin's readme.txt (at most 10 lookups), falling back to the ?ver=
// parameter on the plugin's homepage assets, and renders "slug
// version" pairs, marking versions that could not be read as unknown.
func describePluginVersions(s *Scanner, slugs []string, body string) string {
	const maxLookups = 10
	var parts []string
	for i, slug := range slugs {
		if i >= maxLookups {
			parts = append(parts, fmt.Sprintf("+%d more", len(slugs)-maxLookups))
			break
		}
		ver := "unknown"
		if status, _, rbody, _, err := s.fetch("/wp-content/plugins/" + slug + "/readme.txt"); err == nil && status == 200 {
			if m := stableTagRe.FindStringSubmatch(rbody); m != nil {
				ver = m[1]
			}
		}
		if ver == "unknown" {
			if v := versionFromAsset(body, "plugins", slug); v != "" {
				ver = v
			}
		}
		parts = append(parts, slug+" "+ver)
	}
	return strings.Join(parts, ", ")
}

// describeThemeVersions looks up the Version header in each detected
// theme's style.css (at most 5 lookups), falling back to the ?ver=
// parameter on the theme's homepage assets, and renders "slug
// version" pairs, marking versions that could not be read as unknown.
func describeThemeVersions(s *Scanner, slugs []string, body string) string {
	const maxLookups = 5
	var parts []string
	for i, slug := range slugs {
		if i >= maxLookups {
			parts = append(parts, fmt.Sprintf("+%d more", len(slugs)-maxLookups))
			break
		}
		ver := "unknown"
		if status, _, cbody, _, err := s.fetch("/wp-content/themes/" + slug + "/style.css"); err == nil && status == 200 {
			if m := styleVersionRe.FindStringSubmatch(cbody); m != nil {
				ver = m[1]
			}
		}
		if ver == "unknown" {
			if v := versionFromAsset(body, "themes", slug); v != "" {
				ver = v
			}
		}
		parts = append(parts, slug+" "+ver)
	}
	return strings.Join(parts, ", ")
}

// uniqueMatches returns the distinct capture-group-1 matches in order
// of first appearance.
func uniqueMatches(re *regexp.Regexp, body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		slug := strings.ToLower(m[1])
		if !seen[slug] {
			seen[slug] = true
			out = append(out, slug)
		}
	}
	return out
}

// joinSlugs renders a slug list, truncating long lists.
func joinSlugs(slugs []string) string {
	const max = 12
	if len(slugs) <= max {
		return strings.Join(slugs, ", ")
	}
	return strings.Join(slugs[:max], ", ") + fmt.Sprintf(", +%d more", len(slugs)-max)
}

// ---------------------------------------------------------------------
// Cookie flags
// ---------------------------------------------------------------------

// parseCookieFlags splits one Set-Cookie header into its name and a
// set of lowercase attribute names.
func parseCookieFlags(header string) (string, map[string]bool) {
	parts := strings.Split(header, ";")
	name := strings.TrimSpace(parts[0])
	if i := strings.Index(name, "="); i >= 0 {
		name = name[:i]
	}
	flags := map[string]bool{}
	for _, p := range parts[1:] {
		attr := strings.ToLower(strings.TrimSpace(p))
		if i := strings.Index(attr, "="); i >= 0 {
			attr = attr[:i]
		}
		flags[attr] = true
	}
	return name, flags
}

// capNames dedupes cookie names and caps the list so a server
// setting hundreds of cookies cannot flood the report title.
func capNames(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	if len(out) > 10 {
		out = append(out[:10], fmt.Sprintf("+%d more", len(out)-10))
	}
	return out
}

func checkCookies(s *Scanner) []Finding {
	_, hdr, _, finalURL, err := s.fetch("/")
	if err != nil {
		return nil
	}
	cookies := hdr.Values("Set-Cookie")
	if len(cookies) == 0 {
		return nil
	}
	// Cookies are set by the final URL after redirects, so an
	// http:// address that upgrades to https:// still needs Secure.
	isHTTPS := strings.HasPrefix(s.base, "https://") || strings.HasPrefix(finalURL, "https://")
	var noSecure, noHTTPOnly, noSameSite, sameSiteNoneInsecure []string
	for _, c := range cookies {
		name, flags := parseCookieFlags(c)
		if isHTTPS && !flags["secure"] {
			noSecure = append(noSecure, name)
		}
		if !flags["httponly"] {
			noHTTPOnly = append(noHTTPOnly, name)
		}
		if !flags["samesite"] {
			noSameSite = append(noSameSite, name)
		}
		if !flags["secure"] && strings.Contains(strings.ToLower(c), "samesite=none") {
			sameSiteNoneInsecure = append(sameSiteNoneInsecure, name)
		}
	}
	noSecure, noHTTPOnly, noSameSite, sameSiteNoneInsecure = capNames(noSecure), capNames(noHTTPOnly), capNames(noSameSite), capNames(sameSiteNoneInsecure)
	var out []Finding
	if len(noSecure) > 0 {
		out = append(out, Finding{
			Check:       "cookies",
			Severity:    SevLow,
			Title:       "Cookies without the Secure flag: " + strings.Join(noSecure, ", "),
			Detail:      "Without Secure, browsers may send these cookies over plain HTTP.",
			Remediation: "Set the Secure flag on all cookies (WordPress does this automatically for logged-in sessions when the site URL is HTTPS).",
			URL:         finalURL,
		})
	}
	if len(noHTTPOnly) > 0 {
		out = append(out, Finding{
			Check:       "cookies",
			Severity:    SevLow,
			Title:       "Cookies without the HttpOnly flag: " + strings.Join(noHTTPOnly, ", "),
			Detail:      "Without HttpOnly, JavaScript can read these cookies, which worsens XSS impact.",
			Remediation: "Set the HttpOnly flag on session and auth cookies.",
			URL:         finalURL,
		})
	}
	if len(sameSiteNoneInsecure) > 0 {
		out = append(out, Finding{
			Check:       "cookies",
			Severity:    SevMedium,
			Title:       "Cookies with SameSite=None but no Secure flag: " + strings.Join(sameSiteNoneInsecure, ", "),
			Detail:      "SameSite=None sends the cookie on every cross-site request; without Secure it also travels over plain HTTP, and modern browsers reject the combination outright.",
			Remediation: "Add the Secure flag to SameSite=None cookies, or use SameSite=Lax when cross-site sending is not required.",
			URL:         finalURL,
		})
	}
	if len(noSameSite) > 0 {
		out = append(out, Finding{
			Check:       "cookies",
			Severity:    SevLow,
			Title:       "Cookies without a SameSite attribute: " + strings.Join(noSameSite, ", "),
			Detail:      "Without SameSite, browsers send these cookies on cross-site requests (CSRF risk).",
			Remediation: "Set SameSite=Lax (or Strict where possible) on all cookies.",
			URL:         finalURL,
		})
	}
	return out
}

// ---------------------------------------------------------------------
// Server information disclosure
// ---------------------------------------------------------------------

var serverVersionRe = regexp.MustCompile(`(?i)(apache|nginx|litespeed|microsoft-iis|cloudflare)/[0-9]`)

func checkServerInfo(s *Scanner) []Finding {
	_, hdr, _, finalURL, err := s.fetch("/")
	if err != nil {
		return nil
	}
	var out []Finding
	if srv := hdr.Get("Server"); srv != "" && serverVersionRe.MatchString(srv) {
		out = append(out, Finding{
			Check:       "server-info",
			Severity:    SevLow,
			Title:       "Server header discloses software version",
			Detail:      "Version disclosure helps attackers target known vulnerabilities for this server build.",
			Remediation: "Hide the version: server_tokens off in nginx, ServerTokens Prod in Apache.",
			URL:         finalURL,
			Evidence:    "Server: " + srv,
		})
	}
	if xpb := hdr.Get("X-Powered-By"); xpb != "" {
		out = append(out, Finding{
			Check:       "server-info",
			Severity:    SevLow,
			Title:       "X-Powered-By header discloses technology",
			Detail:      "Reveals the server-side stack and often its version.",
			Remediation: "Remove the X-Powered-By header (expose_php = Off in php.ini, and strip it at the web server).",
			URL:         finalURL,
			Evidence:    "X-Powered-By: " + xpb,
		})
	}
	if acao := hdr.Get("Access-Control-Allow-Origin"); acao == "*" {
		out = append(out, Finding{
			Check:       "server-info",
			Severity:    SevLow,
			Title:       "CORS allows any origin (Access-Control-Allow-Origin: *)",
			Detail:      "Any website can read responses from this origin. Harmless for fully public content, risky when responses differ per user.",
			Remediation: "Restrict Access-Control-Allow-Origin to the origins the site actually needs.",
			URL:         finalURL,
			Evidence:    "Access-Control-Allow-Origin: *",
		})
	}
	return out
}

// ---------------------------------------------------------------------
// WordPress REST API index
// ---------------------------------------------------------------------

func checkWPJSONInfo(s *Scanner) []Finding {
	status, _, body, finalURL, err := s.fetch("/wp-json/")
	if err != nil || status != 200 {
		return nil
	}
	if strings.Contains(body, `"namespaces"`) && strings.Contains(body, `"routes"`) {
		return []Finding{{
			Check:       "wp-json-info",
			Severity:    SevInfo,
			Title:       "REST API index is public",
			Detail:      "/wp-json/ confirms the site runs WordPress and lists the available API namespaces.",
			Remediation: "No action required for most sites; restrict REST API access when the API is not used publicly.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// Login page exposure
// ---------------------------------------------------------------------

func checkLoginExposure(s *Scanner) []Finding {
	status, _, body, finalURL, err := s.fetch("/wp-login.php")
	if err != nil || status != 200 {
		return nil
	}
	if strings.Contains(body, "loginform") && (strings.Contains(body, `name="log"`) || strings.Contains(body, `name='log'`)) {
		return []Finding{{
			Check:       "login-exposure",
			Severity:    SevInfo,
			Title:       "Login page is publicly reachable",
			Detail:      "wp-login.php answers anonymous visitors, so it can be brute-forced.",
			Remediation: "Enforce strong passwords, limit login attempts, and enable two-factor authentication for admin accounts.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// HTTP methods (TRACE + OPTIONS)
// ---------------------------------------------------------------------

func checkHTTPMethods(s *Scanner) []Finding {
	var out []Finding
	if status, _, body, finalURL, err := s.fetchMethod("TRACE", "/"); err == nil && status == 200 {
		if strings.Contains(body, "TRACE /") {
			out = append(out, Finding{
				Check:       "http-methods",
				Severity:    SevLow,
				Title:       "HTTP TRACE method is enabled",
				Detail:      "TRACE echoes the request back; combined with XSS it can leak headers (cross-site tracing).",
				Remediation: "Disable the TRACE method (TraceEnable Off in Apache, and block it in nginx).",
				URL:         finalURL,
			})
		}
	}
	// OPTIONS reveals the methods the server claims to support. PUT,
	// DELETE and PATCH on a WordPress front end are rarely needed and
	// widen the attack surface when left open.
	if status, hdr, _, finalURL, err := s.fetchMethod("OPTIONS", "/"); err == nil && (status == 200 || status == 204) {
		var dangerous []string
		for _, m := range strings.Split(strings.Join(hdr.Values("Allow"), ","), ",") {
			switch strings.ToUpper(strings.TrimSpace(m)) {
			case "PUT", "DELETE", "PATCH":
				dangerous = append(dangerous, strings.ToUpper(strings.TrimSpace(m)))
			}
		}
		if len(dangerous) > 0 {
			out = append(out, Finding{
				Check:       "http-methods",
				Severity:    SevLow,
				Title:       "Dangerous HTTP methods allowed: " + strings.Join(dangerous, ", "),
				Detail:      "The server advertises write methods on the site root; they are rarely needed for a WordPress front end.",
				Remediation: "Restrict allowed methods to GET, POST, HEAD and OPTIONS at the web server (e.g. limit_except in nginx, <LimitExcept> in Apache).",
				URL:         finalURL,
				Evidence:    "Allow: " + hdr.Get("Allow"),
			})
		}
	}
	return out
}

// ---------------------------------------------------------------------
// Leftover install wizards
// ---------------------------------------------------------------------

func checkInstallLeftover(s *Scanner) []Finding {
	var out []Finding
	// install.php shows its setup form only when WordPress is not
	// installed yet. On a live site with a configured wp-config.php
	// that means anyone can run the install and create the admin
	// account. An installed site answers "Already Installed" instead,
	// which has none of these markers.
	if status, _, body, finalURL, err := s.fetch("/wp-admin/install.php"); err == nil && status == 200 {
		if strings.Contains(body, "weblog_title") && strings.Contains(body, "admin_email") {
			out = append(out, Finding{
				Check:       "install-leftover",
				Severity:    SevHigh,
				Title:       "WordPress installation wizard is reachable",
				Detail:      "install.php shows the setup form, so anyone could complete the installation and create an administrator account.",
				Remediation: "Finish or remove the installation: if the site is live, the database tables are missing, restore them, and block /wp-admin/install.php at the web server.",
				References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
				URL:         finalURL,
			})
		}
	}
	// setup-config.php shows its database form only when wp-config.php
	// is missing. An installed site redirects or errors instead.
	if status, _, body, finalURL, err := s.fetch("/wp-admin/setup-config.php"); err == nil && status == 200 {
		if strings.Contains(body, `name="dbname"`) && strings.Contains(body, `name="uname"`) {
			out = append(out, Finding{
				Check:       "install-leftover",
				Severity:    SevHigh,
				Title:       "WordPress setup-config wizard is reachable",
				Detail:      "setup-config.php shows the database setup form, which means wp-config.php is missing and the wizard is open to anyone.",
				Remediation: "Restore wp-config.php from backup, and block /wp-admin/setup-config.php at the web server.",
				References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
				URL:         finalURL,
			})
		}
	}
	return out
}

// ---------------------------------------------------------------------
// Open user registration
// ---------------------------------------------------------------------

func checkRegistrationOpen(s *Scanner) []Finding {
	if status, _, body, finalURL, err := s.fetch("/my-account/"); err == nil && status == 200 &&
		strings.Contains(body, "woocommerce-form-register") &&
		(strings.Contains(body, `name="email"`) || strings.Contains(body, `name='email'`)) {
		return []Finding{{
			Check:       "registration-open",
			Severity:    SevLow,
			Title:       "User registration is open (WooCommerce my-account)",
			Detail:      "Anyone can create a customer account on this shop. That is normal for stores, but invites spam accounts when registration is not needed.",
			Remediation: "If public sign-ups are not needed, disable account creation in WooCommerce settings and WordPress membership settings.",
			URL:         finalURL,
		}}
	}
	status, _, body, finalURL, err := s.fetch("/wp-login.php?action=register")
	if err != nil || status != 200 {
		return nil
	}
	if (strings.Contains(body, `name="user_login"`) || strings.Contains(body, `name='user_login'`)) &&
		(strings.Contains(body, `name="user_email"`) || strings.Contains(body, `name='user_email'`)) {
		return []Finding{{
			Check:       "registration-open",
			Severity:    SevLow,
			Title:       "User registration is open",
			Detail:      "Anyone can create an account on this site. That is fine for membership sites, but often it is left on by accident and invites spam accounts.",
			Remediation: "If public sign-ups are not needed, turn off membership in Settings → General (uncheck \"Anyone can register\"), or restrict registration with a plugin.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// PHP error logs (v0.5.0)
// ---------------------------------------------------------------------

// errorLogMarkers must appear in the body before a 200 counts as a
// finding, so soft-404 pages never trigger this check.
// phpErrorRe matches actual PHP error output, not articles about it:
// real log lines carry a colon after the level, a stack frame, or an
// uncaught-exception header.
var phpErrorRe = regexp.MustCompile(`(PHP (Fatal error|Parse error|Warning|Notice|Deprecated|Recoverable fatal error):|Fatal error:|Parse error:|Uncaught (Error|Exception)|WordPress database error|Stack trace:\s*#0|Call to undefined function)`)

var errorLogMarkers = []string{"PHP Fatal error:", "PHP Warning:", "PHP Notice:", "PHP Parse error:", "Stack trace:", "WordPress database error"}

func checkErrorLogs(s *Scanner) []Finding {
	paths := []string{"/error_log", "/php_errorlog", "/wp-content/error_log", "/wp-admin/error_log"}
	return flatten(parallelMap(len(paths), func(i int) []Finding {
		p := paths[i]
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 || !s.servedAtPath(finalURL, p) {
			return nil
		}
		for _, m := range errorLogMarkers {
			if strings.Contains(body, m) {
				return []Finding{{
					Check:       "error-logs",
					Severity:    SevMedium,
					Title:       "PHP error log is publicly readable: " + p,
					Detail:      "The log contains PHP error output (" + m + "), which leaks file paths and internals to any visitor.",
					Remediation: "Move error logs outside the web root, block *.log files from web access, and set display_errors = Off on production.",
					URL:         finalURL,
				}}
			}
		}
		return nil
	}))
}

// ---------------------------------------------------------------------
// Backup artifacts: leftover migration installers and stray dumps
// (v0.5.0)
// ---------------------------------------------------------------------

var backupArtifacts = []struct {
	path        string
	severity    string
	title       string
	detail      string
	fix         string
	marker      string
	contentType string
}{
	{"/installer.php", SevHigh, "Duplicator installer.php is reachable", "A leftover migration installer can overwrite the database when its archive is still present.", "Delete installer.php and its archive after migration; never leave them on a live site.", "Duplicator Installer|Duplicator Pro", ""},
	{"/installer-backup.php", SevHigh, "Duplicator installer backup is reachable", "A leftover migration installer can overwrite the database when its archive is still present.", "Delete installer-backup.php and its archive after migration; never leave them on a live site.", "Duplicator Installer|Duplicator Pro", ""},
	{"/dump.sql", SevHigh, "dump.sql database dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/site.sql", SevHigh, "site.sql database dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/wordpress.sql", SevHigh, "wordpress.sql database dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/db_backup.sql", SevHigh, "db_backup.sql database dump is downloadable", "A database dump is served to anyone who asks, including user and content data.", "Delete the dump from the web root; store backups outside the web root.", "CREATE TABLE|INSERT INTO|MySQL dump|PostgreSQL database dump", ""},
	{"/site.zip", SevHigh, "site.zip archive is downloadable", "A backup archive is served to anyone who asks.", "Delete the archive from the web root; store backups outside the web root.", "", "zip"},
	{"/backup.tar.gz", SevHigh, "backup.tar.gz archive is downloadable", "A backup archive is served to anyone who asks.", "Delete the archive from the web root; store backups outside the web root.", "", "gzip"},
}

func checkBackupArtifacts(s *Scanner) []Finding {
	return flatten(parallelMap(len(backupArtifacts), func(i int) []Finding {
		f := backupArtifacts[i]
		status, hdr, body, finalURL, err := s.fetch(f.path)
		if err != nil || status != 200 || !s.servedAtPath(finalURL, f.path) {
			return nil
		}
		if f.marker != "" && !bodyHasMarker(body, f.marker) {
			return nil
		}
		if f.contentType != "" && !strings.Contains(hdr.Get("Content-Type"), f.contentType) {
			return nil
		}
		return []Finding{{
			Check:       "backup-artifacts",
			Severity:    f.severity,
			Title:       f.title,
			Detail:      f.detail,
			Remediation: f.fix,
			References:  []string{"https://wordpress.org/documentation/article/hardening-wordpress/"},
			URL:         finalURL,
		}}
	}))
}

// ---------------------------------------------------------------------
// Config files: dependency manifests and server configs (v0.5.0)
// ---------------------------------------------------------------------

var configFiles = []struct {
	path     string
	severity string
	title    string
	detail   string
	fix      string
	marker   string
}{
	{"/composer.json", SevLow, "composer.json is public", "Reveals the PHP dependencies the site uses.", "Block composer.json from web access.", `"require"|"autoload"`},
	{"/composer.lock", SevMedium, "composer.lock is public", "Reveals exact PHP dependency versions, which helps attackers target known CVEs.", "Block composer.lock from web access.", `"packages"`},
	{"/package.json", SevLow, "package.json is public", "Reveals the JavaScript dependencies and build tooling.", "Block package.json from web access.", `"dependencies"|"devDependencies"|"scripts"`},
	{"/package-lock.json", SevMedium, "package-lock.json is public", "Reveals exact JavaScript dependency versions, which helps attackers target known CVEs.", "Block package-lock.json from web access.", `"packages"`},
	{"/.htaccess", SevMedium, ".htaccess is served as text", "Server configuration (rewrites, redirects, access rules) is exposed.", "Configure the server never to serve .htaccess (Apache blocks it by default; check for overrides).", "RewriteEngine"},
	{"/web.config", SevMedium, "web.config is served as text", "IIS server configuration is exposed.", "Block web.config from web access.", "<configuration>"},
}

func checkConfigFiles(s *Scanner) []Finding {
	return flatten(parallelMap(len(configFiles), func(i int) []Finding {
		f := configFiles[i]
		status, _, body, finalURL, err := s.fetch(f.path)
		if err != nil || status != 200 || !s.servedAtPath(finalURL, f.path) || !bodyHasMarker(body, f.marker) {
			return nil
		}
		return []Finding{{
			Check:       "config-files",
			Severity:    f.severity,
			Title:       f.title,
			Detail:      f.detail,
			Remediation: f.fix,
			URL:         finalURL,
		}}
	}))
}

// ---------------------------------------------------------------------
// Secrets in page source (v0.5.0)
// ---------------------------------------------------------------------

var secretPatterns = []struct {
	name     string
	re       *regexp.Regexp
	severity string
	detail   string
}{
	{"AWS access key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), SevHigh, "An AWS access key ID is embedded in a public page. Rotate it and check CloudTrail for misuse."},
	{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`), SevCritical, "A private key header is embedded in a public page. Treat the key as compromised: revoke and replace it."},
	{"Google API key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`), SevHigh, "A Google API key is embedded in a public page. Restrict it by referrer/IP in Google Cloud Console, or rotate it."},
	{"Slack token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), SevHigh, "A Slack token is embedded in a public page. Revoke it from the Slack admin panel."},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), SevMedium, "A JWT is embedded in a public page. If it is a live session or API token, revoke it."},
	{"hardcoded credential", regexp.MustCompile(`(?i)(api[_-]?key|apikey|secret|passwd|password)\s*[:=]\s*["'][^"'\s]{8,}["']`), SevMedium, "A credential-like string is hardcoded in page source. Verify manually; secrets belong server-side, never in served pages or scripts."},
}

var (
	internalIPRe = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	emailRe      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// redactSecret keeps only a short prefix of a matched secret, so the
// report never contains the secret itself.
func redactSecret(m string) string {
	if len(m) <= 8 {
		return "[redacted]"
	}
	return m[:8] + "…[redacted]"
}

// uniqueFullMatches returns the distinct full matches in order of
// first appearance, for patterns without a capture group.
func uniqueFullMatches(re *regexp.Regexp, body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(body, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

var scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)

// sameHostScriptPaths extracts up to 8 same-host .js paths (relative
// to the scan base) linked from a page. External scripts are never
// fetched: the scanner only talks to the target it was given.
func (s *Scanner) sameHostScriptPaths(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range scriptSrcRe.FindAllStringSubmatch(body, -1) {
		src := strings.TrimSpace(m[1])
		u, err := url.Parse(src)
		if err != nil {
			continue
		}
		if u.Host != "" && u.Host != s.origHost {
			continue // third-party script, not ours to fetch
		}
		p := u.EscapedPath()
		if !strings.HasSuffix(strings.ToLower(p), ".js") {
			continue
		}
		if s.basePath != "" {
			if !strings.HasPrefix(p, s.basePath+"/") {
				continue
			}
			p = strings.TrimPrefix(p, s.basePath)
		}
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func checkSecretsInSource(s *Scanner) []Finding {
	paths := []string{"/", "/wp-login.php"}
	pageFindings := flatten(parallelMap(len(paths), func(i int) []Finding {
		p := paths[i]
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 || body == "" {
			return nil
		}
		return scanSecrets(body, p, finalURL, true)
	}))
	// Secrets also hide in the site's own JavaScript files, which
	// every visitor downloads. Fetch the same-host scripts the
	// homepage links and scan them the same way.
	_, _, home, _, err := s.fetch("/")
	if err != nil || home == "" {
		return pageFindings
	}
	scripts := s.sameHostScriptPaths(home)
	jsFindings := flatten(parallelMap(len(scripts), func(i int) []Finding {
		p := scripts[i]
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 || body == "" {
			return nil
		}
		return scanSecrets(body, p, finalURL, false)
	}))
	return append(pageFindings, jsFindings...)
}

// scanSecrets runs the secret patterns over one body. label is the
// path shown in finding titles; includeEmail is off for scripts,
// where addresses are usually library credits, not leaks.
func scanSecrets(body, p, finalURL string, includeEmail bool) []Finding {
	{
		var out []Finding
		for _, pat := range secretPatterns {
			m := ""
			for _, cand := range pat.re.FindAllString(body, -1) {
				lower := strings.ToLower(cand)
				if strings.Contains(lower, "example") || strings.Contains(lower, "changeme") ||
					strings.Contains(lower, "your-") || strings.Contains(lower, "placeholder") ||
					strings.Contains(lower, "xxxx") {
					continue
				}
				m = cand
				break
			}
			if m != "" {
				out = append(out, Finding{
					Check:       "secrets-in-source",
					Severity:    pat.severity,
					Title:       "Possible " + pat.name + " in page source: " + p,
					Detail:      pat.detail,
					Remediation: "Remove the secret from anything the web server serves, rotate it, and audit for misuse.",
					URL:         finalURL,
					Evidence:    redactSecret(m),
				})
			}
		}
		if ips := uniqueFullMatches(internalIPRe, body); len(ips) > 0 {
			out = append(out, Finding{
				Check:       "secrets-in-source",
				Severity:    SevLow,
				Title:       fmt.Sprintf("Internal IP address(es) in page source (%d): %s", len(ips), ips[0]),
				Detail:      "Internal network addresses help attackers map the infrastructure behind the site.",
				Remediation: "Remove internal IPs from public pages, scripts and comments.",
				URL:         finalURL,
				Evidence:    ips[0],
			})
		}
		if emails := uniqueFullMatches(emailRe, body); includeEmail && len(emails) > 0 {
			out = append(out, Finding{
				Check:       "secrets-in-source",
				Severity:    SevInfo,
				Title:       fmt.Sprintf("Email address(es) visible in page source (%d)", len(emails)),
				Detail:      "Public email addresses get harvested for spam and phishing.",
				Remediation: "Use a contact form instead of plain email addresses, or obfuscate them.",
				URL:         finalURL,
				Evidence:    emails[0],
			})
		}
		return out
	}
}

// ---------------------------------------------------------------------
// PHP errors in page output (v0.5.0)
// ---------------------------------------------------------------------

var phpErrorMarkers = []string{"Fatal error:", "Parse error:", "PHP Warning:", "PHP Notice:", "PHP Deprecated:", "Stack trace:", "Call to undefined function", "WordPress database error", "Uncaught Error", "Uncaught Exception"}

func checkPHPErrors(s *Scanner) []Finding {
	paths := []string{"/", "/wp-login.php", "/feed/"}
	return flatten(parallelMap(len(paths), func(i int) []Finding {
		p := paths[i]
		var out []Finding
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 {
			return nil
		}
		for _, m := range phpErrorMarkers {
			if i := strings.Index(body, m); i >= 0 {
				line := body[i:]
				if j := strings.IndexAny(line, "\r\n"); j >= 0 {
					line = line[:j]
				}
				out = append(out, Finding{
					Check:       "php-errors",
					Severity:    SevMedium,
					Title:       "PHP error output visible on " + p,
					Detail:      "Error output (" + m + ") leaks file paths and internals to any visitor.",
					Remediation: "Set display_errors = Off and log_errors = On in php.ini, and fix the underlying error.",
					URL:         finalURL,
					Evidence:    line,
				})
				break
			}
		}
		return out
	}))
}

// ---------------------------------------------------------------------
// CORS misconfiguration: origin reflection (v0.5.0)
// ---------------------------------------------------------------------

func checkCORS(s *Scanner) []Finding {
	var out []Finding
	reported := map[string]bool{}
	for _, evil := range []string{"https://evil.example.com", "null"} {
		for _, p := range []string{"/", "/wp-json/"} {
			if reported[p] {
				continue // one finding per path is enough
			}
			status, hdr, _, finalURL, err := s.fetchMethodHeaders("GET", p, map[string]string{"Origin": evil})
			if err != nil || status == 0 {
				continue
			}
			acao := hdr.Get("Access-Control-Allow-Origin")
			if acao == "" || acao == "*" {
				continue // "*" alone is already reported by server-info.
			}
			if acao != evil {
				continue // A fixed allow-list that does not include us: fine.
			}
			sev := SevMedium
			detail := "The server reflects any Origin in Access-Control-Allow-Origin, so any website can read responses from this origin."
			if strings.EqualFold(hdr.Get("Access-Control-Allow-Credentials"), "true") {
				sev = SevHigh
				detail = "The server reflects any Origin AND allows credentials, so any website can make authenticated cross-origin requests and read the responses."
			}
			out = append(out, Finding{
				Check:       "cors-misconfig",
				Severity:    sev,
				Title:       "CORS reflects arbitrary origins on " + p,
				Detail:      detail,
				Remediation: "Return Access-Control-Allow-Origin only for origins the site actually needs; never reflect the request Origin, and never combine a reflected origin with Allow-Credentials: true.",
				References:  []string{"https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"},
				URL:         finalURL,
				Evidence:    "Access-Control-Allow-Origin: " + acao,
			})
			reported[p] = true
		}
	}
	return out
}

// ---------------------------------------------------------------------
// GraphQL introspection (v0.5.0)
// ---------------------------------------------------------------------

func checkGraphQL(s *Scanner) []Finding {
	status, hdr, body, finalURL, err := s.fetch("/graphql?query={__schema{queryType{name}}}")
	if err != nil || status != 200 {
		return nil
	}
	var gql struct {
		Data *struct {
			Schema *struct {
				QueryType *struct {
					Name string `json:"name"`
				} `json:"queryType"`
			} `json:"__schema"`
		} `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	isJSON := json.Unmarshal([]byte(body), &gql) == nil &&
		strings.Contains(hdr.Get("Content-Type"), "json")
	if isJSON && gql.Data != nil && gql.Data.Schema != nil && gql.Data.Schema.QueryType != nil {
		return []Finding{{
			Check:       "graphql-introspection",
			Severity:    SevMedium,
			Title:       "GraphQL introspection is enabled",
			Detail:      "Anyone can dump the full GraphQL schema, which maps every query, mutation and type for an attacker.",
			Remediation: "Disable introspection on production (WPGraphQL: disable introspection via filter), or restrict /graphql to trusted clients.",
			URL:         finalURL,
		}}
	}
	if isJSON && (gql.Data != nil || gql.Errors != nil) {
		return []Finding{{
			Check:       "graphql-introspection",
			Severity:    SevInfo,
			Title:       "GraphQL endpoint is present (introspection appears disabled)",
			Detail:      "/graphql answers queries; introspection did not return a schema.",
			Remediation: "No action required; keep introspection disabled and review which queries are public.",
			URL:         finalURL,
		}}
	}
	return nil
}

// ---------------------------------------------------------------------
// Server status pages and phpMyAdmin (v0.5.0)
// ---------------------------------------------------------------------

var serverStatusPages = []struct {
	path     string
	severity string
	title    string
	detail   string
	fix      string
	marker   string
}{
	{"/server-status", SevHigh, "Apache server-status page is public", "mod_status exposes live requests, client IPs and URLs to anyone.", "Restrict /server-status to localhost (Require local) or disable mod_status.", "Apache Server Status"},
	{"/server-info", SevMedium, "Apache server-info page is public", "mod_info exposes the full server configuration.", "Restrict /server-info to localhost or disable mod_info.", "Apache Server Information"},
	{"/phpmyadmin/", SevMedium, "phpMyAdmin is reachable", "A database admin panel on a predictable URL invites brute-force attacks.", "Restrict phpMyAdmin by IP or put it behind HTTP basic auth; keep it updated.", "<title>phpMyAdmin|pma_username"},
	{"/phpMyAdmin/", SevMedium, "phpMyAdmin is reachable", "A database admin panel on a predictable URL invites brute-force attacks.", "Restrict phpMyAdmin by IP or put it behind HTTP basic auth; keep it updated.", "<title>phpMyAdmin|pma_username"},
}

func checkServerStatus(s *Scanner) []Finding {
	return flatten(parallelMap(len(serverStatusPages), func(i int) []Finding {
		f := serverStatusPages[i]
		status, _, body, finalURL, err := s.fetch(f.path)
		if err != nil || status != 200 || !s.servedAtPath(finalURL, f.path) || !bodyHasMarker(body, f.marker) {
			return nil
		}
		return []Finding{{
			Check:       "server-status",
			Severity:    f.severity,
			Title:       f.title,
			Detail:      f.detail,
			Remediation: f.fix,
			URL:         finalURL,
		}}
	}))
}

// ---------------------------------------------------------------------
// wp-cron triggerable (v0.5.0)
// ---------------------------------------------------------------------

func checkWPCron(s *Scanner) []Finding {
	status, _, body, finalURL, err := s.fetch("/wp-cron.php")
	if err != nil || status != 200 {
		return nil
	}
	if len(strings.TrimSpace(body)) > 512 {
		return nil // Probably a soft-404 page, not wp-cron.
	}
	return []Finding{{
		Check:       "wp-cron",
		Severity:    SevInfo,
		Title:       "wp-cron.php is publicly triggerable",
		Detail:      "Anyone can trigger scheduled tasks by requesting wp-cron.php, which can be abused to load the server.",
		Remediation: "Define DISABLE_WP_CRON and trigger wp-cron.php from a real server cron job instead.",
		URL:         finalURL,
	}}
}

// ---------------------------------------------------------------------
// Open redirect in wp-login.php (v0.5.0)
// ---------------------------------------------------------------------

func checkOpenRedirect(s *Scanner) []Finding {
	for _, dest := range []string{"https://evil.example.com/", "//evil.example.com/"} {
		status, hdr, _, err := s.fetchNoFollow("/wp-login.php?redirect_to=" + dest)
		if err != nil {
			continue
		}
		if status >= 300 && status < 400 {
			loc := hdr.Get("Location")
			locURL, perr := url.Parse(loc)
			if perr == nil && locURL.Hostname() == "evil.example.com" {
				return []Finding{{
					Check:       "open-redirect",
					Severity:    SevMedium,
					Title:       "Open redirect in wp-login.php (redirect_to)",
					Detail:      "The login page redirects to an attacker-controlled URL, which enables phishing: victims trust the site's own domain in the link.",
					Remediation: "Only allow same-site redirect targets (wp_safe_redirect / wp_validate_redirect) and strip redirect_to parameters that point elsewhere.",
					URL:         s.base + "/wp-login.php?redirect_to=" + dest,
					Evidence:    "Location: " + loc,
				}}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Sitemap username leaks (v0.5.0)
// ---------------------------------------------------------------------

var sitemapAuthorRe = regexp.MustCompile(`(?i)<loc>[^<]*(/author/|author-sitemap)[^<]*</loc>`)

func checkSitemapLeaks(s *Scanner) []Finding {
	paths := []string{"/wp-sitemap.xml", "/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap-users-1.xml", "/author-sitemap.xml"}
	parts := parallelMap(len(paths), func(i int) []Finding {
		p := paths[i]
		status, _, body, finalURL, err := s.fetch(p)
		if err != nil || status != 200 || !sitemapAuthorRe.MatchString(body) {
			return nil
		}
		return []Finding{{
			Check:       "sitemap-leaks",
			Severity:    SevLow,
			Title:       "Sitemap exposes author archives: " + p,
			Detail:      "Author archive URLs in the sitemap reveal usernames to anyone.",
			Remediation: "Exclude author archives from the sitemap when author pages are not needed, or set display names that differ from login names.",
			URL:         finalURL,
		}}
	})
	for _, part := range parts {
		if len(part) > 0 {
			return part
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Known vulnerabilities via the WPScan API (v0.6.0, needs -wpscan-key)
// ---------------------------------------------------------------------

// wpScanAPIBase is the WPScan Vulnerability Database API v3 endpoint.
// It is a variable only so tests can point it at a local fake API; the
// shipped binary always sends the token to wpvulndb.com and nowhere
// else, whatever the environment says.
var wpScanAPIBase = "https://wpvulndb.com/api/v3/"

func wpScanAPIURL() string {
	return wpScanAPIBase
}

// splitVersionSegment splits a dotted version segment into its
// leading number (as a string, so absurdly long numbers cannot
// overflow) and the remaining suffix, e.g. "3beta1" -> ("3", "beta1").
func splitVersionSegment(seg string) (string, string) {
	i := 0
	for i < len(seg) && seg[i] >= '0' && seg[i] <= '9' {
		i++
	}
	return strings.TrimLeft(seg[:i], "0"), seg[i:]
}

// compareNumericStrings compares two digit strings by value.
func compareNumericStrings(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// compareVersions compares two dotted version strings: -1 if a < b, 0 if
// equal, +1 if a > b. Missing segments count as 0 ("1.2" == "1.2.0"), and a
// bare segment sorts after a suffixed one ("1.0" > "1.0-beta").
func compareVersions(a, b string) int {
	a = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(a), "v"))
	b = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(b), "v"))
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		na, ra := splitVersionSegment(sa)
		nb, rb := splitVersionSegment(sb)
		if c := compareNumericStrings(na, nb); c != 0 {
			return c
		}
		if ra != rb {
			if ra == "" {
				return 1
			}
			if rb == "" {
				return -1
			}
			if ra < rb {
				return -1
			}
			return 1
		}
	}
	return 0
}

type wpScanVuln struct {
	Title      string  `json:"title"`
	FixedIn    *string `json:"fixed_in"` // null = no fix released yet
	References struct {
		CVE []string `json:"cve"`
		URL []string `json:"url"`
	} `json:"references"`
}

type wpScanEntry struct {
	LatestVersion   string       `json:"latest_version"`
	Vulnerabilities []wpScanVuln `json:"vulnerabilities"`
}

var (
	errWPScanBadKey = errors.New("wpscan api key rejected")
	errWPScanLimit  = errors.New("wpscan api request limit reached")
)

// sameHostRedirect refuses redirects that change host or downgrade
// HTTPS to HTTP, so API tokens and queries never wander to a
// different server than the one addressed.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return http.ErrUseLastResponse
	}
	if req.URL.Host != via[0].URL.Host ||
		(via[0].URL.Scheme == "https" && req.URL.Scheme == "http") {
		return fmt.Errorf("blocked API redirect to %s", req.URL.Host)
	}
	return nil
}

// fetchWPScanEntry queries the WPScan API for one component. kind is one of
// "plugins", "themes" or "wordpresses"; key is the slug, or the version for
// core. A 404 (unknown slug) returns a nil entry with no error.
func fetchWPScanEntry(kind, key, token string, timeout time.Duration) (*wpScanEntry, error) {
	path := key
	if kind == "wordpresses" {
		// The WPScan API wants the core version with dots replaced by
		// spaces in the path, e.g. wordpresses/6 8 1.
		path = strings.ReplaceAll(key, ".", " ")
	}
	endpoint := wpScanAPIURL() + kind + "/" + url.PathEscape(path)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Token token="+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "wpguard/"+version)
	client := &http.Client{Timeout: timeout, CheckRedirect: sameHostRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		// Fall through to parsing.
	case http.StatusNotFound:
		return nil, nil
	case http.StatusUnauthorized:
		return nil, errWPScanBadKey
	case http.StatusTooManyRequests, http.StatusForbidden:
		return nil, errWPScanLimit
	default:
		return nil, fmt.Errorf("wpscan api: unexpected status %d", resp.StatusCode)
	}
	// Responses are keyed by the slug (or the dotted version for core).
	var decoded map[string]wpScanEntry
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, err
	}
	entry, ok := decoded[key]
	if !ok {
		return nil, nil
	}
	return &entry, nil
}

// wpComponent is one versioned WordPress component: core, a plugin or a theme.
type wpComponent struct {
	kind    string // "wordpress", "plugin" or "theme"
	slug    string // slug, or the version itself for core
	version string
}

// detectComponents returns the WordPress core version and the versions of the
// plugins and themes visible on the homepage, using the same discovery as
// the plugins-themes check (readme.txt / style.css, falling back to asset
// ?ver= parameters). Components whose version cannot be determined are left
// out: the database cannot judge an unknown version.
func detectComponents(s *Scanner) []wpComponent {
	var out []wpComponent
	if v := detectedWPVersion(s); v != "" {
		out = append(out, wpComponent{kind: "wordpress", slug: v, version: v})
	}
	_, _, body, _, err := s.fetch("/")
	if err != nil || body == "" {
		return out
	}
	slugs := uniqueMatches(pluginSlugRe, body)
	for i, slug := range slugs {
		if i >= 10 {
			break
		}
		ver := ""
		if status, _, rbody, _, err := s.fetch("/wp-content/plugins/" + slug + "/readme.txt"); err == nil && status == 200 {
			if m := stableTagRe.FindStringSubmatch(rbody); m != nil {
				ver = m[1]
			}
		}
		if ver == "" {
			ver = versionFromAsset(body, "plugins", slug)
		}
		if ver != "" {
			out = append(out, wpComponent{kind: "plugin", slug: slug, version: ver})
		}
	}
	slugs = uniqueMatches(themeSlugRe, body)
	for i, slug := range slugs {
		if i >= 5 {
			break
		}
		ver := ""
		if status, _, cbody, _, err := s.fetch("/wp-content/themes/" + slug + "/style.css"); err == nil && status == 200 {
			if m := styleVersionRe.FindStringSubmatch(cbody); m != nil {
				ver = m[1]
			}
		}
		if ver == "" {
			ver = versionFromAsset(body, "themes", slug)
		}
		if ver != "" {
			out = append(out, wpComponent{kind: "theme", slug: slug, version: ver})
		}
	}
	return out
}

// maxVulnsPerComponent caps how many vulnerability findings one component
// can produce, so a slug with a long history does not flood the report.
const maxVulnsPerComponent = 5

// checkVulnDB looks every detected component version up in the WPScan
// Vulnerability Database. It stays completely silent without -wpscan-key:
// no key, no requests, no findings.
func checkVulnDB(s *Scanner) []Finding {
	if s.wpscanKey == "" {
		return nil
	}
	var out []Finding
	limited, badKey := false, false
	for _, comp := range detectComponents(s) {
		kind := comp.kind + "s" // "plugins", "themes"
		if comp.kind == "wordpress" {
			kind = "wordpresses"
		}
		entry, err := fetchWPScanEntry(kind, comp.slug, s.wpscanKey, s.timeout)
		switch {
		case err == errWPScanBadKey:
			badKey = true
		case err == errWPScanLimit:
			limited = true
		case err != nil || entry == nil:
			// Network trouble, an unknown slug or an empty record:
			// nothing to report, move on to the next component.
			continue
		}
		if badKey || limited {
			break
		}
		var hits []wpScanVuln
		for _, vuln := range entry.Vulnerabilities {
			if vuln.FixedIn == nil || strings.TrimSpace(*vuln.FixedIn) == "" || compareVersions(comp.version, *vuln.FixedIn) < 0 {
				hits = append(hits, vuln)
			}
		}
		for i, vuln := range hits {
			if i >= maxVulnsPerComponent {
				break
			}
			detail := vuln.Title
			fixed := "no fix released yet"
			remediation := "No fixed release is known. Remove or replace this " + comp.kind + " until the vendor ships a fix, and watch the WPScan entry for updates."
			if vuln.FixedIn != nil && strings.TrimSpace(*vuln.FixedIn) != "" {
				fixed = "fixed in " + *vuln.FixedIn
				remediation = "Update to " + *vuln.FixedIn + " or later (" + compLabel(comp) + " " + comp.version + " is installed)."
			}
			if i == maxVulnsPerComponent-1 && len(hits) > maxVulnsPerComponent {
				detail += fmt.Sprintf(" (+%d more known vulnerabilities for this version)", len(hits)-maxVulnsPerComponent)
			}
			out = append(out, Finding{
				Check:       "vuln-db",
				Severity:    SevHigh,
				Title:       "Known vulnerability in " + compLabel(comp),
				Detail:      detail,
				Evidence:    compLabel(comp) + " " + comp.version + " installed (" + fixed + ")",
				Remediation: remediation,
				References:  vulnReferences(vuln),
				URL:         s.base,
			})
		}
	}
	switch {
	case badKey:
		out = append(out, Finding{
			Check:       "vuln-db",
			Severity:    SevInfo,
			Title:       "WPScan API key rejected",
			Detail:      "The WPScan API returned 401 for the supplied token, so no vulnerability data was checked.",
			Remediation: "Check the token from wpscan.com and re-run with -wpscan-key.",
			URL:         s.base,
		})
	case limited:
		out = append(out, Finding{
			Check:       "vuln-db",
			Severity:    SevInfo,
			Title:       "WPScan API request limit reached",
			Detail:      "The WPScan API quota was exhausted partway through the scan, so later components were not checked.",
			Remediation: "Wait for the daily quota to reset (free tier: 25 requests/day) or use a higher-tier token.",
			URL:         s.base,
		})
	}
	return out
}

func compLabel(comp wpComponent) string {
	switch comp.kind {
	case "wordpress":
		return "WordPress core"
	case "plugin":
		return "plugin " + comp.slug
	default:
		return "theme " + comp.slug
	}
}

func vulnReferences(vuln wpScanVuln) []string {
	var refs []string
	for _, cve := range vuln.References.CVE {
		refs = append(refs, "https://www.cve.org/CVERecord?id="+strings.ToUpper(cve))
	}
	for _, u := range vuln.References.URL {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			refs = append(refs, u)
		}
	}
	if len(refs) > 3 {
		refs = refs[:3]
	}
	return refs
}
