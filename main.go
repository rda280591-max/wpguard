package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"
)

const version = "1.0.0"

// toolVersion is the same value under a name that cannot be
// shadowed by a local variable called version.
const toolVersion = version

type scanOptions struct {
	timeout   time.Duration
	userAgent string
	insecure  bool
	auth      string
	wpscanKey string
}

// resolveWPScanKey picks the WPScan API token: the -wpscan-key flag wins,
// otherwise the WPGUARD_WPSCAN_KEY environment variable, otherwise empty
// (the vuln-db check stays silent). The token is never stored anywhere by
// wpguard itself, the flag or the user's own shell provides it per run.
func resolveWPScanKey(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return strings.TrimSpace(os.Getenv("WPGUARD_WPSCAN_KEY"))
}

func main() {
	target := flag.String("url", "", "Target site, e.g. https://example.com")
	listFile := flag.String("list", "", "File with one target URL per line (# comments and blank lines allowed)")
	timeout := flag.Duration("timeout", 10*time.Second, "Per-request timeout")
	jsonOut := flag.Bool("json", false, "Print findings as JSON")
	htmlOut := flag.String("html", "", "Also write an HTML report to this file")
	noColor := flag.Bool("no-color", false, "Disable colored output")
	insecure := flag.Bool("insecure", false, "Skip TLS certificate verification for HTTP requests (for self-signed test sites)")
	userAgent := flag.String("ua", "wpguard/"+version, "User-Agent header to send")
	auth := flag.String("auth", "", "HTTP basic auth as user:pass (for lab sites behind a password gate)")
	wpscanKey := flag.String("wpscan-key", "", "WPScan API token for the vuln-db check (free at wpscan.com; without it the check stays silent; falls back to WPGUARD_WPSCAN_KEY)")
	showVersion := flag.Bool("version", false, "Print the wpguard version and exit")
	flag.Parse()

	// Ctrl+C stops the scan at once instead of leaving the user
	// staring at a hung terminal.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		fmt.Fprintln(os.Stderr, "\nInterrupted.")
		os.Exit(130)
	}()

	// A bare positional argument is the site: wpguard example.com
	if flag.NArg() > 0 {
		if flag.NArg() > 1 || *target != "" {
			fmt.Fprintln(os.Stderr, "error: give one site, either as an argument or with -url")
			os.Exit(2)
		}
		*target = flag.Arg(0)
	}
	if *timeout < time.Second || *timeout > 5*time.Minute {
		fmt.Fprintln(os.Stderr, "error: -timeout must be between 1s and 5m")
		os.Exit(2)
	}

	// No arguments in a terminal (double-clicked on Windows):
	// ask for the site instead of printing usage.
	interactive := len(os.Args) == 1 && stdinIsTerminal() && stdoutIsTerminal()
	if interactive {
		site, ok := promptForSite()
		if !ok {
			return
		}
		*target = site
		defer waitForEnter()
	}

	if *showVersion {
		fmt.Println("wpguard " + version)
		return
	}

	targets, err := collectTargets(*target, *listFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "wpguard "+version+", passive, read-only WordPress security checks.")
		fmt.Fprintln(os.Stderr, "Usage: wpguard -url https://example.com  OR  wpguard -list urls.txt")
		fmt.Fprintln(os.Stderr, "Only scan sites you own or have written permission to test.")
		flag.PrintDefaults()
		os.Exit(2)
	}

	opts := scanOptions{timeout: *timeout, userAgent: *userAgent, insecure: *insecure, auth: *auth, wpscanKey: resolveWPScanKey(*wpscanKey)}
	started := time.Now()
	results := make([]TargetResult, 0, len(targets))
	for _, t := range targets {
		results = append(results, scanTarget(t, opts))
	}
	elapsed := time.Since(started)

	if *jsonOut {
		if err := printJSONReport(results); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	} else {
		printTextReport(results, !*noColor && stdoutIsTerminal(), elapsed)
	}
	if *htmlOut != "" {
		if err := writeHTMLReport(*htmlOut, results, elapsed); err != nil {
			fmt.Fprintln(os.Stderr, "error writing HTML report:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "HTML report written to %s\n", *htmlOut)
	}

	if interactive {
		return // waitForEnter runs via defer
	}

	// Exit 1 when anything Medium or worse was found on any target, so
	// scripts and CI can use wpguard as a gate.
	for _, r := range results {
		switch worstSeverity(r.Findings) {
		case SevCritical, SevHigh, SevMedium:
			os.Exit(1)
		}
	}
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// normalizeTarget adds https:// to a bare domain like example.com.
func normalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"'")
	if s == "" {
		return s
	}
	if strings.HasPrefix(s, "//") {
		s = "https:" + s
	} else if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

// promptForSite reads a site address. q quits.
func promptForSite() (string, bool) {
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("wpguard " + version + ", WordPress security scanner")
	fmt.Println("Only scan a site you own or have written permission to test.")
	fmt.Println()
	for {
		fmt.Print("Enter your site address (e.g. example.com), or q to quit: ")
		line, err := reader.ReadString('\n')
		site := strings.TrimSpace(line)
		if site == "q" || site == "Q" || (err != nil && site == "") {
			return "", false
		}
		if site == "" {
			fmt.Println("Please type a site address first.")
			continue
		}
		site = normalizeTarget(site)
		fmt.Println("Scanning " + sanitizeTarget(site) + " ...")
		fmt.Println()
		return site, true
	}
}

// waitForEnter keeps the window open after a double-click run.
func waitForEnter() {
	fmt.Println()
	fmt.Print("Done. Press Enter to close.")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// collectTargets merges -url and -list into one target list.
func collectTargets(single, listFile string) ([]string, error) {
	var targets []string
	if single != "" {
		targets = append(targets, normalizeTarget(single))
	}
	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			targets = append(targets, normalizeTarget(line))
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if len(targets) > 1000 {
		return nil, fmt.Errorf("too many targets: %d (limit 1000 per run)", len(targets))
	}
	// Drop duplicates, keep first-seen order.
	seen := map[string]bool{}
	uniq := targets[:0]
	for _, t := range targets {
		if !seen[t] {
			seen[t] = true
			uniq = append(uniq, t)
		}
	}
	return uniq, nil
}

// scanTarget runs all checks against one target, in parallel, and
// returns the findings in registry order. An unreachable or invalid
// target produces a single connectivity finding instead of failing
// the whole run, so multi-target scans keep going.
func scanTarget(rawURL string, opts scanOptions) TargetResult {
	display := sanitizeTarget(rawURL)
	scanner, err := NewScanner(rawURL, opts.timeout, opts.userAgent, opts.insecure, opts.auth)
	if err != nil {
		return TargetResult{Target: display, Findings: []Finding{{
			Check:    "connectivity",
			Severity: SevHigh,
			Title:    "Invalid target URL",
			Detail:   err.Error(),
			URL:      display,
		}}}
	}
	defer scanner.client.CloseIdleConnections()
	scanner.wpscanKey = opts.wpscanKey
	if status, _, _, _, err := scanner.fetch("/"); err != nil {
		findings := []Finding{{
			Check:    "connectivity",
			Severity: SevHigh,
			Title:    "Target unreachable",
			Detail:   err.Error(),
			URL:      display,
		}}
		// A certificate problem must not end the scan silently:
		// the TLS check can still inspect the certificate and say
		// exactly what is wrong with it.
		if strings.HasPrefix(scanner.base, "https://") && isTLSError(err) {
			findings = append(findings, runCheck(Check{Name: "tls", Run: checkTLS}, scanner)...)
		}
		return TargetResult{Target: display, Findings: sanitizeFindings(findings)}
	} else if status == http.StatusForbidden || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		// A WAF/CDN block or rate limit on the homepage means every
		// check would judge the block page, not the site: header
		// findings would be false positives and file checks false
		// negatives. Report the block instead of a fake clean bill.
		return TargetResult{Target: display, Findings: []Finding{{
			Check:       "connectivity",
			Severity:    SevMedium,
			Title:       fmt.Sprintf("Scan blocked: homepage answered %d", status),
			Detail:      "A WAF, CDN or rate limit blocked the scanner, so the results would describe the block page, not the site. The scan was stopped and is incomplete.",
			Remediation: "Whitelist the scanner's IP or user agent in the WAF/CDN, or run the scan from an allowed network, then scan again.",
			URL:         display,
		}}, Requests: int(scanner.Requests())}
	} else if status == http.StatusUnauthorized {
		// A password gate: every check would only see the 401 page,
		// so report the gate itself instead of misleading findings.
		return TargetResult{Target: display, Findings: []Finding{{
			Check:       "connectivity",
			Severity:    SevHigh,
			Title:       "Target requires HTTP authentication",
			Detail:      "The site answered 401 Unauthorized.",
			Remediation: "Re-run with -auth user:pass for sites behind a password gate.",
			URL:         display,
		}}}
	}

	scanner.primeSoft404()

	// Checks are independent (the shared http.Client is safe for
	// concurrent use), so run them in parallel and reassemble in
	// registry order for a deterministic report.
	perCheck := make([][]Finding, len(allChecks))
	var wg sync.WaitGroup
	for i, c := range allChecks {
		wg.Add(1)
		go func(i int, c Check) {
			defer wg.Done()
			perCheck[i] = runCheck(c, scanner)
		}(i, c)
	}
	wg.Wait()

	findings := []Finding{}
	for _, fs := range perCheck {
		findings = append(findings, fs...)
	}
	// The homepage loaded but a WAF/rate limit answered several of
	// the sensitive paths: file checks may have been blind, so a
	// clean-looking report must say it is incomplete.
	if hits := scanner.BlockedHits(); hits >= 3 {
		findings = append(findings, Finding{
			Check:       "connectivity",
			Severity:    SevMedium,
			Title:       fmt.Sprintf("Scan partially blocked: %d requests hit a WAF or rate limit", hits),
			Detail:      "The homepage loaded, but several sensitive paths were answered with a block page or rate limit instead of the site itself. File-exposure checks may have missed real problems, so treat a clean result as incomplete.",
			Remediation: "Whitelist the scanner's IP or user agent in the WAF/CDN, or run the scan from an allowed network, then scan again.",
			URL:         display,
		})
	}
	return TargetResult{Target: display, Findings: sanitizeFindings(findings), Requests: int(scanner.Requests())}
}

// runCheck runs one check and turns a panic into a finding instead
// of crashing the whole scan: a hostile or broken site must never
// take the tool down with it.
func runCheck(c Check, scanner *Scanner) (out []Finding) {
	defer func() {
		if r := recover(); r != nil {
			out = []Finding{{
				Check:    "internal",
				Severity: SevInfo,
				Title:    "Check " + c.Name + " failed internally",
				Detail:   fmt.Sprintf("The check panicked on this site's responses (%v). This is a wpguard bug; please report it with the target URL.", r),
				URL:      scanner.base,
			}}
		}
	}()
	return c.Run(scanner)
}

func sanitizeFindings(findings []Finding) []Finding {
	out := make([]Finding, len(findings))
	for i, f := range findings {
		out[i] = sanitizeFinding(f)
	}
	return out
}

// isTLSError reports whether err came from the TLS handshake or
// certificate verification, as opposed to DNS or a refused port.
func isTLSError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "certificate")
}
