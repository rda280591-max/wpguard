<div align="center">

# wpguard

**Type your site address. See what's exposed. Fix it.**

A WordPress security scanner in a single file. No install, no
dependencies, no account. 29 read-only checks, and every finding
comes with a concrete fix and a reference link.

[![License: MIT](https://img.shields.io/github/license/rda280591-max/wpguard)](LICENSE)
[![Release](https://img.shields.io/github/v/release/rda280591-max/wpguard)](https://github.com/rda280591-max/wpguard/releases)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8)](go.mod)
[![Stars](https://img.shields.io/github/stars/rda280591-max/wpguard?style=social)](https://github.com/rda280591-max/wpguard/stargazers)

### [⬇ Download for Windows](https://github.com/rda280591-max/wpguard/releases/download/v1.0.0/wpguard-windows-amd64.exe)

### [⬇ Download for Mac (Apple Silicon)](https://github.com/rda280591-max/wpguard/releases/download/v1.0.0/wpguard-macos-arm64) · [Mac (Intel)](https://github.com/rda280591-max/wpguard/releases/download/v1.0.0/wpguard-macos-amd64) · [Linux](https://github.com/rda280591-max/wpguard/releases/download/v1.0.0/wpguard-linux-amd64)

[Quickstart](#quickstart) · [What it checks](#what-it-checks) · [Sample output](#sample-output) · [FAQ](#faq) · [فارسی](README.fa.md)

</div>

## Why wpguard?

Most WordPress hacks don't start with a zero-day. They start with a
`wp-config.php.bak` anyone can download, a debug.log left public, an
admin username leaking through the REST API, or a core version with
known holes. wpguard looks for exactly that class of problem: the
stuff a site owner can find in a minute and fix the same day.

It only sends read-only requests to public pages. It doesn't log in,
doesn't brute force, doesn't exploit anything. Think of it as a
checklist that runs itself.

## Quickstart

30 seconds, start to finish:

1. Download the file for your system above.
2. Open it. On Windows, just double-click. On Mac and Linux, open a
   terminal in the download folder and run `./wpguard-macos-arm64`
   (or the Linux file name). If Mac says the file is not trusted,
   right-click it and choose Open.
3. Type your site address, for example `example.com`, and press
   Enter. You don't need to type `https://`.

The scan takes a few seconds. Read the results, fix what matters,
press Enter to close.

> **Only scan a site you own**, or one where the owner gave you
> written permission. These checks only read public pages, but
> scanning other people's sites without permission is still not okay.

## Sample output

Real output from a test site running an old WordPress:

```text
wpguard 1.0.0, scan of http://127.0.0.1:8899
10 finding(s), 1 HIGH, 1 MEDIUM, 5 LOW, 3 INFO

[HIGH] outdated-wp, WordPress 6.2.1 has known security issues
    This release is flagged insecure by wordpress.org. Update immediately.
    fix: Back up the site, then update WordPress from Dashboard → Updates to the latest stable release.
    ref: https://wordpress.org/download/releases/

[LOW] wp-version, WordPress version disclosed in generator meta tag: 6.2.1
    Version disclosure helps attackers target known vulnerabilities for this release.
    fix: Remove the generator tag (remove_action('wp_head', 'wp_generator')) or hide the version with a hardening plugin.
    evidence: <meta name="generator" content="WordPress 6.2.1">

[MEDIUM] tls, Site is served over plain HTTP
    No TLS: logins and cookies travel in cleartext.
    fix: Put the site behind HTTPS (e.g. a free Let's Encrypt certificate) and redirect HTTP to HTTPS.
```

Every finding has a severity, what it means, how to fix it, the
evidence it was based on (secrets are redacted), and a reference.

## What it checks

29 checks, all read-only:

| Check | What it looks for |
|---|---|
| `security-headers` | Missing HSTS, CSP, X-Frame-Options, Permissions-Policy, weak HSTS values, duplicate conflicting headers, and a framable login page |
| `wp-version` | WordPress version leaking via generator tag, `?ver=`, readme.html, RSS |
| `outdated-wp` | Old or insecure core version, per the wordpress.org API |
| `plugins-themes` | Installed plugins and themes and their versions |
| `exposed-files` | Public wp-config backups, `.git`, `.env`, database dumps, phpinfo, debug.log |
| `install-leftover` | install.php and setup-config.php still reachable |
| `directory-listing` | Open directory listings under wp-content and friends |
| `user-enumeration` | Usernames leaking via `?author=1` and the REST API |
| `xmlrpc` | XML-RPC left enabled |
| `tls` | No HTTPS, old TLS, weak ciphers, expired or weak certificates |
| `cookies` | Cookies missing Secure, HttpOnly or SameSite |
| `server-info` | Server version headers and wide-open CORS |
| `wp-json-info` | REST API index reachable |
| `login-exposure` | Login page reachable by anyone |
| `registration-open` | Anyone can register an account |
| `http-methods` | TRACE and other risky HTTP methods |
| `robots` | robots.txt pointing at WordPress paths |
| `error-logs` | Public PHP error logs |
| `backup-artifacts` | Migration leftovers, SQL dumps, backup archives |
| `config-files` | Public composer.json, package.json, .htaccess, web.config |
| `secrets-in-source` | Keys and tokens sitting in page source and the site's own JavaScript files (evidence is redacted) |
| `php-errors` | PHP errors and stack traces in pages |
| `cors-misconfig` | CORS reflecting any origin |
| `graphql-introspection` | GraphQL introspection left on |
| `server-status` | server-status pages and public phpMyAdmin |
| `wp-cron` | wp-cron.php triggerable from outside |
| `open-redirect` | Open redirect on wp-login.php |
| `sitemap-leaks` | Usernames leaking through author sitemaps |
| `vuln-db` | Known vulnerabilities for your versions (needs a free WPScan key) |

It is careful about false alarms: sites that answer every unknown
path with the homepage (soft-404) don't get fake "exposed .env"
findings, and if a firewall blocks the scan, wpguard says the result
is incomplete instead of calling the site clean.

## How it compares

| | wpguard | WPScan | Online scanners |
|---|---|---|---|
| Install | One file, double-click | Ruby + gems | Nothing |
| Account / API key | Not needed (optional WPScan key for one check) | Needed for vulnerability data | Usually an account |
| Approach | Read-only checks, fix included | Deep enumeration, attack-oriented options | Varies |
| Output | Terminal, JSON, HTML report | Terminal, JSON | Web page |
| Price | Free, MIT | Free tier + paid | Free tier + paid |

WPScan goes deeper and is the right tool for a full audit. wpguard
is the one you can hand to a shop owner who has never opened a
terminal.

## For developers

```bash
wpguard -url example.com
wpguard -url https://example.com -json          # machine-readable
wpguard -url https://example.com -html report.html
wpguard -list urls.txt -html report.html        # many sites at once
wpguard -url https://example.com -timeout 20s
wpguard -version
```

Run `wpguard -h` for all flags. Exit code is 1 when a finding is
medium or worse, so it works as a CI gate.

Two flags are worth knowing about:

- `-insecure` skips TLS verification. Use it for a local test site
  with a self-signed certificate.
- `-wpscan-key` turns on the `vuln-db` check, which compares your
  WordPress, plugin and theme versions against the WPScan
  vulnerability database. The key is free at wpscan.com. You can
  also set the `WPGUARD_WPSCAN_KEY` environment variable instead of
  passing the flag every time. Without a key, that one check stays
  off and the rest still run.

## FAQ

**Is it safe to run on my live site?**
Yes. It sends ordinary GET requests to public pages, about 90 of
them, with a cap on parallel requests. Nothing is changed, uploaded
or deleted.

**My site is behind Cloudflare / a WAF. What happens?**
If the firewall blocks the scan, wpguard reports that the result is
incomplete and suggests whitelisting your IP. It won't pretend a
blocked scan means a clean site.

**Does it find every vulnerability?**
No. It covers exposure and misconfiguration, the problems behind
most real-world break-ins. It is not a replacement for updates,
backups, or a professional audit.

**Why Go?**
One static binary for Windows, Mac and Linux, fast parallel checks,
nothing for the user to install.

## Build from source

You need Go 1.23 or newer.

```bash
git clone https://github.com/rda280591-max/wpguard
cd wpguard
go build -o wpguard .
go test ./...
```

## Contributing

Issues and pull requests are welcome. A good first contribution is a
new check: look at how the existing ones are registered in
`checks.go`, keep it read-only, include a fix and a reference, and
add a test with a local simulator. Please run `go vet ./...` and
`go test ./...` before opening a PR.

Found a false positive? Open an issue with the finding and what your
site actually returns. Those reports make the scanner better.

## Persian docs

[README.fa.md](README.fa.md)

## License

MIT. See [LICENSE](LICENSE).

---

If wpguard found something on your site before someone else did, a
star helps other site owners find it.
