package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Severity levels, worst first.
const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevInfo     = "INFO"
)

var sevOrder = []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

// Finding is one result from one check.
type Finding struct {
	Check       string   `json:"check"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`
	URL         string   `json:"url,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
}

// TargetResult is everything found on one scanned target.
type TargetResult struct {
	Target   string    `json:"target"`
	Findings []Finding `json:"findings"`
	Requests int       `json:"requests,omitempty"` // HTTP requests sent for this target
}

var sevRank = map[string]int{
	SevCritical: 0,
	SevHigh:     1,
	SevMedium:   2,
	SevLow:      3,
	SevInfo:     4,
}

func colorFor(sev string) string {
	switch sev {
	case SevCritical:
		return "\033[1;35m" // bold magenta
	case SevHigh:
		return "\033[1;31m" // bold red
	case SevMedium:
		return "\033[1;33m" // bold yellow
	case SevLow:
		return "\033[1;36m" // bold cyan
	default:
		return "\033[0;37m" // gray
	}
}

const colorReset = "\033[0m"

// clean strips terminal control characters from server-supplied text.
// A hostile or compromised site must not be able to repaint the
// user's terminal, fake report lines, or hide findings with ANSI
// escapes embedded in headers, slugs or error output.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		// Control characters and Unicode format characters (bidi
		// overrides, zero-width marks) can repaint the terminal or
		// disguise report lines, so they never survive.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

var userinfoRe = regexp.MustCompile(`(?i)(https?://)[^/\s]+@`)

// sanitizeFinding makes one finding safe to print, store or ship:
// control characters stripped, credentials removed from any URL in
// the text, and every field capped so a hostile server cannot flood
// the report through a giant header or error line.
func sanitizeFinding(f Finding) Finding {
	scrub := func(v string, max int) string {
		return truncateRunes(clean(userinfoRe.ReplaceAllString(v, "$1")), max)
	}
	f.Check = scrub(f.Check, 64)
	f.Severity = scrub(f.Severity, 16)
	f.Title = scrub(f.Title, 300)
	f.Detail = scrub(f.Detail, 1000)
	f.Remediation = scrub(f.Remediation, 1000)
	f.URL = scrub(f.URL, 500)
	f.Evidence = scrub(f.Evidence, 300)
	if len(f.References) > 5 {
		f.References = f.References[:5]
	}
	for i, ref := range f.References {
		f.References[i] = scrub(ref, 500)
	}
	return f
}

func sanitizeResults(results []TargetResult) []TargetResult {
	out := make([]TargetResult, len(results))
	for i, r := range results {
		findings := make([]Finding, len(r.Findings))
		for j, f := range r.Findings {
			findings[j] = sanitizeFinding(f)
		}
		out[i] = TargetResult{Target: clean(userinfoRe.ReplaceAllString(r.Target, "$1")), Findings: findings, Requests: r.Requests}
	}
	return out
}

// truncateRunes cuts s to at most n runes without splitting UTF-8.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// stdoutIsTerminal reports whether stdout is a terminal (not a pipe
// or a file), so colors are only used when a human is watching.
func stdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// countBySeverity returns per-severity counts in worst-first order,
// skipping severities with zero findings.
func countBySeverity(findings []Finding) [][2]interface{} {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	var out [][2]interface{}
	for _, sev := range sevOrder {
		if counts[sev] > 0 {
			out = append(out, [2]interface{}{sev, counts[sev]})
		}
	}
	return out
}

func formatSummary(findings []Finding) string {
	var parts []string
	for _, kv := range countBySeverity(findings) {
		parts = append(parts, fmt.Sprintf("%d %s", kv[1], kv[0]))
	}
	if len(parts) == 0 {
		return "no findings"
	}
	return strings.Join(parts, ", ")
}

func printTextReport(results []TargetResult, useColor bool, elapsed time.Duration) {
	for _, r := range results {
		fmt.Printf("wpguard %s, scan of %s\n", version, clean(r.Target))
		fmt.Printf("%d finding(s), %s\n\n", len(r.Findings), formatSummary(r.Findings))
		for _, f := range r.Findings {
			label := "[" + f.Severity + "]"
			if useColor {
				label = colorFor(f.Severity) + label + colorReset
			}
			fmt.Printf("%s %s, %s\n", label, clean(f.Check), clean(f.Title))
			if f.Detail != "" {
				fmt.Printf("    %s\n", clean(f.Detail))
			}
			if f.Remediation != "" {
				fmt.Printf("    fix: %s\n", clean(f.Remediation))
			}
			if f.URL != "" {
				fmt.Printf("    %s\n", clean(f.URL))
			}
			if f.Evidence != "" {
				fmt.Printf("    evidence: %s\n", strings.TrimSpace(truncateRunes(clean(f.Evidence), 160)))
			}
			for _, ref := range f.References {
				fmt.Printf("    ref: %s\n", clean(ref))
			}
			fmt.Println()
		}
	}
	fmt.Printf("Scanned %d target(s) in %s (%d HTTP requests).\n", len(results), elapsed.Round(time.Millisecond), totalRequests(results))
}

// totalRequests sums the HTTP requests sent across all targets.
func totalRequests(results []TargetResult) int {
	total := 0
	for _, r := range results {
		total += r.Requests
	}
	return total
}

func printJSONReport(results []TargetResult) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(sanitizeResults(results))
}

// worstSeverity returns the most severe level present, or "" when
// there are no findings.
func worstSeverity(findings []Finding) string {
	worst := ""
	for _, f := range findings {
		rank, ok := sevRank[f.Severity]
		if !ok {
			continue
		}
		if worst == "" || rank < sevRank[worst] {
			worst = f.Severity
		}
	}
	return worst
}

type htmlSevCount struct {
	Severity string
	Count    int
}

type htmlTargetView struct {
	Target   string
	Findings []Finding
	Counts   []htmlSevCount
}

const htmlReportTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wpguard security scan report</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1c1917;background:#fafaf9}
h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;word-break:break-all}
.meta{color:#78716c;font-size:.9rem}
.summary{margin:.5rem 0}
table{width:100%;border-collapse:collapse;margin-top:.5rem}
th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid #e7e5e4;vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:#78716c}
.badge{display:inline-block;padding:.1rem .5rem;border-radius:999px;font-size:.75rem;font-weight:700;color:#fff}
.CRITICAL{background:#a21caf}.HIGH{background:#dc2626}.MEDIUM{background:#d97706}.LOW{background:#0891b2}.INFO{background:#78716c}
.url{color:#78716c;font-size:.85rem;word-break:break-all}
.fix{color:#15803d}.evidence{color:#78716c;font-size:.85rem;word-break:break-all}
footer{margin-top:2rem;color:#a8a29e;font-size:.8rem}
</style>
</head>
<body>
<h1>wpguard {{.Version}} &mdash; security scan report</h1>
<p class="meta">Generated {{.Generated}} &middot; {{.TargetCount}} target(s) scanned in {{.Elapsed}} ({{.Requests}} HTTP requests) &middot; passive, read-only checks. Scan only sites you own or have written permission to test.</p>
{{range .Results}}
<h2>{{.Target}}</h2>
<p class="summary">{{range .Counts}}<span class="badge {{.Severity}}">{{.Severity}}: {{.Count}}</span> {{end}}{{if not .Counts}}No findings.{{end}}</p>
{{if .Findings}}
<table>
<tr><th>Severity</th><th>Check</th><th>Finding</th></tr>
{{range .Findings}}
<tr><td><span class="badge {{.Severity}}">{{.Severity}}</span></td><td>{{.Check}}</td><td><strong>{{.Title}}</strong>{{if .Detail}}<br>{{.Detail}}{{end}}{{if .Remediation}}<br><span class="fix">Fix: {{.Remediation}}</span>{{end}}{{if .Evidence}}<br><span class="evidence">Evidence: {{.Evidence}}</span>{{end}}{{if .URL}}<br><span class="url">{{.URL}}</span>{{end}}{{range .References}}<br><span class="url">{{.}}</span>{{end}}</td></tr>
{{end}}
</table>
{{end}}
{{end}}
<footer>Generated by wpguard {{.Version}}.</footer>
</body>
</html>
`

// writeHTMLReport renders a standalone, client-ready HTML report.
func writeHTMLReport(path string, results []TargetResult, elapsed time.Duration) error {
	tmpl, err := template.New("report").Parse(htmlReportTemplate)
	if err != nil {
		return err
	}
	views := make([]htmlTargetView, 0, len(results))
	for _, r := range results {
		findings := make([]Finding, len(r.Findings))
		for i, f := range r.Findings {
			f.Title, f.Detail, f.Remediation = clean(f.Title), clean(f.Detail), clean(f.Remediation)
			f = sanitizeFinding(f)
			findings[i] = f
		}
		v := htmlTargetView{Target: clean(r.Target), Findings: findings}
		for _, kv := range countBySeverity(r.Findings) {
			v.Counts = append(v.Counts, htmlSevCount{Severity: kv[0].(string), Count: kv[1].(int)})
		}
		views = append(views, v)
	}
	data := struct {
		Version     string
		Generated   string
		TargetCount int
		Elapsed     string
		Requests    int
		Results     []htmlTargetView
	}{
		Version:     version,
		Generated:   time.Now().Format("2006-01-02 15:04:05"),
		TargetCount: len(results),
		Elapsed:     elapsed.Round(time.Millisecond).String(),
		Requests:    totalRequests(results),
		Results:     views,
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write the report through a symlink: %s", path)
		}
		if fi.IsDir() {
			return fmt.Errorf("report path is a directory: %s", path)
		}
	}
	// Render fully before touching the file, so a failure never
	// leaves a truncated report behind. Reports can name exposed
	// files and usernames, so keep them owner-only.
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return err
	}
	// Write to a fresh temp file in the same directory and rename
	// it over the target: the report is never half-written, the
	// permissions are 0600 from the first byte, and a symlink
	// swapped in after the check above is replaced itself instead
	// of being followed.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wpguard-report-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Windows refuses to rename over an existing file.
		if rmErr := os.Remove(path); rmErr != nil {
			return err
		}
		return os.Rename(tmpName, path)
	}
	return nil
}
