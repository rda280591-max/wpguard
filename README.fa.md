# wpguard — اسکنر امنیتی وردپرس (Go) — نسخه‌ی ۱.۰.۰

ابزار خطِ فرمان برای بررسیِ امنیتیِ سایت‌های وردپرسی. فقط درخواست‌های
read-only می‌فرسته و چیزی رو خراب نمی‌کنه. ۲۹ چک موازی اجرا می‌شن، چند
سایت رو می‌شه با هم اسکن کرد، هر finding راهِ حلِ مشخص و منبع داره،
گزارشِ آماده‌ی مشتری (HTML) هم می‌ده، و ته هر گزارش تعداد درخواست‌های
HTTP چاپ می‌شه.

## چک‌ها (۲۹ تا)

| چک | چی رو پیدا می‌کنه |
|---|---|
| `security-headers` | هدرهای امنیتیِ گمشده (HSTS، CSP، X-Frame-Options، Permissions-Policy و...) + مقدارِ ضعیفِ HSTS (max-age کوتاه، نبودِ includeSubDomains) |
| `wp-version` | لو رفتنِ نسخه‌ی وردپرس (meta generator، `?ver=` فایل‌های هسته، readme.html، فید RSS) |
| `outdated-wp` | نسخه‌ی قدیمی یا ناامن طبق API رسمی wordpress.org (نسخه از generator یا readme یا فید RSS پیدا می‌شه) |
| `plugins-themes` | پلاگین‌ها و قالب‌های شناسایی‌شده + نسخه‌شون (از readme.txt و style.css، و اگه نبود از `?ver=` فایل‌ها) |
| `exposed-files` | فایل‌های حساسِ در دسترسِ عموم (wp-config.php و ۷ بکاپ‌ش، ‎.git، ‎.svn، ‎.env و ‎.env.local، سه دامپِ دیتابیس، بکاپِ zip، phpinfo، debug.log) — ۲۱ مسیر |
| `install-leftover` | ویزاردهای نصبِ جامونده (install.php و setup-config.php که فرمِ نصب نشون می‌دن) |
| `directory-listing` | لیست شدنِ دایرکتوری‌ها (uploads، wp-content، wp-includes، plugins، themes، cache، backup، updraft، backups) |
| `user-enumeration` | لو رفتنِ نامِ کاربری (?author=1 و REST API) — نامِ `admin` با شدتِ بالاتر |
| `xmlrpc` | فعال بودنِ XML-RPC |
| `tls` | نبودِ HTTPS، نسخه‌ی ضعیفِ TLS، cipher ضعیف (3DES/RC4)، سرتِ منقضی/خودامضا/نامعتبر، کلیدِ ضعیفِ سرت (RSA زیر ۲۰۴۸) |
| `cookies` | کوکی‌های بدونِ flagهای Secure و HttpOnly و SameSite |
| `server-info` | لو رفتنِ نسخه‌ی سرور (Server و X-Powered-By) و CORSِ باز (`*`) |
| `wp-json-info` | در دسترس بودنِ ایندکسِ REST API |
| `login-exposure` | در دسترس بودنِ صفحه‌ی ورود برای همه |
| `registration-open` | باز بودنِ ثبت‌نامِ کاربر برای همه |
| `http-methods` | فعال بودنِ متدِ TRACE + متدهای خطرناک (PUT/DELETE/PATCH) در هدر Allow |
| `robots` | اشاره‌ی robots.txt به مسیرهای وردپرس |
| `error-logs` | لاگ‌های خطای PHP در دسترسِ عموم (error_log، php_errorlog و...) که مسیر و جزئیاتِ داخلی لو می‌دن |
| `backup-artifacts` | جامونده‌های مهاجرت و بکاپ (installer.php داپلیکیتور، دامپ‌های SQL، آرشیوهای zip و tar.gz) |
| `config-files` | فایل‌های کانفیگِ در دسترس (composer.json/lock، package.json/lock، ‎.htaccess، web.config) |
| `secrets-in-source` | رازهای لو رفته توی سورسِ صفحه و فایل‌های جاوااسکریپتِ خودِ سایت (کلید AWS، کلید خصوصی، توکنِ Slack، کلیدِ گوگل، JWT، IP داخلی، ایمیل) — مدرک همیشه سانسور شده‌ست |
| `php-errors` | خروجیِ خطای PHP توی صفحه‌ها (Fatal، Warning، Stack trace) که مسیر لو می‌ده |
| `cors-misconfig` | بازتابِ هر Origin در CORS (با یا بدونِ credentials) |
| `graphql-introspection` | فعال بودنِ introspection در GraphQL (WPGraphQL) |
| `server-status` | صفحه‌های وضعیتِ سرور (server-status و server-info) و phpMyAdminِ در دسترس |
| `wp-cron` | در دسترس بودنِ wp-cron.php برای همه (قابلِ تحریک از بیرون) |
| `open-redirect` | ریدایرکتِ باز در wp-login.php (پارامترِ redirect_to به دامنه‌ی خارجی) |
| `sitemap-leaks` | لو رفتنِ نامِ کاربری از طریقِ sitemap (آرشیوهای author) |
| `vuln-db` | آسیب‌پذیری‌های شناخته‌شده‌ی نسخه‌ی هسته، پلاگین‌ها و قالب‌ها طبق دیتابیسِ WPScan — فقط با `-wpscan-key`، بدونِ کلید ساکته |

## هر finding چی داره؟

- **severity** (CRITICAL تا INFO)، عنوان، توضیح
- **fix**: راهِ حلِ مشخص برای رفعِ ایراد
- **ref**: لینکِ مرجع (OWASP، مستنداتِ هاردنینگِ وردپرس، ...)
- **evidence**: مدرکِ خام (مثلاً خودِ هدر یا تگِ meta) — هر جا که معنی داشته باشه
- خلاصه‌ی تعدادها به تفکیکِ severity برای هر سایت، مدتِ اسکن، و تعدادِ
  کلِ درخواست‌های HTTP

## قانون استفاده

فقط سایتی رو اسکن کن که **مال خودته** یا **اجازه‌ی کتبیِ صاحبش** رو داری.
اسکنِ سایتِ دیگران بدون اجازه، حتی همین چک‌های passive، کار درستی نیست.

## نصب Go روی اوبونتو

نسخه‌ی apt معمولاً قدیمیه؛ از خودِ go.dev بگیر:

```bash
curl -sL -o /tmp/go.tar.gz "https://go.dev/dl/go1.27.4.linux-amd64.tar.gz"
sudo tar -C /usr/local -xzf /tmp/go.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc
go version
```

## ساخت و اجرا

```bash
go build -o wpguard .
./wpguard -url https://example.com
./wpguard -url https://example.com -json                    # خروجی JSON (با fix و ref)
./wpguard -url https://example.com -html report.html        # گزارش HTML برای مشتری
./wpguard -list urls.txt -html report.html                  # چند سایت با هم (هر خط یه URL)
./wpguard -url https://example.com -timeout 20s             # تایم‌اوت بیشتر
./wpguard -url https://127.0.0.1:9443 -insecure            # سایت تستی با سرتِ self-signed
./wpguard -url https://lab.example.com -auth user:pass -insecure  # سایتِ پشتِ basic auth (مثل لبِ خودت)
./wpguard -url https://example.com -wpscan-key TOKEN          # چکِ vuln-db: مقایسه‌ی نسخه‌ها با دیتابیسِ WPScan
./wpguard -version                                       # چاپِ نسخه
```

## چکِ vuln-db و کلیدِ WPScan

چکِ `vuln-db` نسخه‌ی هسته‌ی وردپرس و هر پلاگین و قالبِ شناسایی‌شده رو با
دیتابیسِ آسیب‌پذیری‌های WPScan مقایسه می‌کنه: اگه نسخه‌ی نصب‌شده قدیمی‌تر
از نسخه‌ی رفع‌شده‌ی یه آسیب‌پذیریِ شناخته‌شده باشه، یه finding با شدتِ
HIGH می‌ده (عنوانِ آسیب‌پذیری + نسخه‌ی رفع‌شده + لینکِ CVE). برای این
کار یه توکنِ رایگان از wpscan.com لازمه (ثبت‌نام → بخشِ API)؛ توکنِ
رایگان (Researcher) روزی ۲۵ تا درخواست و فقط برای استفاده‌ی غیرتجاریه.
هر کامپوننتِ شناسایی‌شده یه درخواست مصرف می‌کنه. توکن رو می‌شه موقعِ
اجرا با فلگ داد، یا یه بار توی شل تنظیمش کرد تا همیشه خونده بشه —
فلگ همیشه بر متغیرِ محیطی اولویت داره:

```bash
echo 'export WPGUARD_WPSCAN_KEY="TOKEN"' >> ~/.bashrc
source ~/.bashrc
```

به‌جای `TOKEN` توکنِ خودت رو بذار. بدونِ فلگ و بدونِ متغیرِ محیطی،
چک کاملاً ساکته و هیچ درخواستی به WPScan نمی‌ره؛ اگه کلید رد بشه یا
سقفِ روزانه تموم بشه، یه finding از نوع INFO می‌گه که چی شد.

فایلِ لیست: هر خط یه URL؛ خط‌های خالی و خط‌هایی که با `#` شروع می‌شن
نادیده گرفته می‌شن. اگه یه سایت توی لیست در دسترس نباشه، اسکن متوقف
نمی‌شه — برای اون سایت یه finding از نوع `connectivity` ثبت می‌شه.

کد خروج: `0` یعنی چیزی در حد Medium یا بدتر پیدا نشد، `1` یعنی پیدا شد
(برای استفاده توی اسکریپت و CI)، `2` یعنی آرگومان اشتباهه.

## تست‌ها

```bash
go test ./...
go test ./... -race   # با بررسیِ race (چک‌ها موازی اجرا می‌شن)
```

تست‌ها (۳۸ تا) با یه سرورِ مجازیِ `httptest` دو تا سایتِ ساختگی می‌سازن:
یکی پُرایراد (همه‌ی چک‌ها به‌جز `vuln-db` باید چیزی پیدا کنن و همه‌ی
findingها باید fix داشته باشن) و یکی تمیز (فقط finding مربوط به HTTP
ساده)، به‌علاوه تستِ TLS با سرتِ self-signed، سرتِ با کلیدِ ضعیفِ ۱۰۲۴
بیتی، سرورِ فقط TLS 1.1، تستِ مقدارِ HSTS، تستِ basic auth و گیتِ ۴۰۱،
تستِ CORS با allow-listِ ثابت، تستِ GraphQL با introspectionِ بسته، تستِ
عدمِ لو رفتنِ رازها توی گزارش، تستِ fetch بدونِ دنبال‌کردنِ ریدایرکت،
تستِ API نسخه‌ها با سرورِ مجازی، تستِ HTML، تستِ حالتِ چندسایتی، تستِ
شمارنده‌ی درخواست‌ها، و ۸ تستِ `vuln-db` با API مجازیِ WPScan (مقایسه‌ی
نسخه‌ها، سکوتِ بدونِ کلید، کلیدِ ردشده، سقفِ درخواست، سقفِ ۵ finding
برای هر کامپوننت)، به‌علاوه تستِ اولویتِ فلگ بر متغیرِ محیطیِ
`WPGUARD_WPSCAN_KEY`.

## چطور یه چکِ جدید اضافه کنی

۱. یه تابع توی `checks.go` بنویس با امضای `func checkX(s *Scanner) []Finding`
   (با `s.fetch("/path")` صفحه رو بگیر و نتیجه رو برگردون). برای هر finding
   حتماً `Remediation` بنویس.
۲. یه خط توی `allChecks` در `scanner.go` اضافه کن.
۳. برای سایتِ ساختگیِ تست، یه handler توی `checks_test.go` اضافه کن که
   ایراد رو داشته باشه، و مطمئن شو تستِ سایتِ تمیز ساکت می‌مونه.

## نقشه‌ی راه (چک‌های بعدی)

- خروجیِ Markdown
- اسکنِ دوره‌ای و مقایسه‌ی گزارش‌ها با هم (diff)
- پشتیبانی از WPVulnerability (بدونِ کلید) به‌عنوانِ جایگزینِ WPScan برای چکِ `vuln-db`

## ساختار فایل‌ها

| فایل | چیه |
|---|---|
| `main.go` | آرگومان‌ها، حالتِ چندسایتی، اجرای موازیِ چک‌ها، کد خروج |
| `scanner.go` | کلاینت HTTP، رجیستریِ چک‌ها، شمارنده‌ی درخواست‌ها، basic auth، هدرهای سفارشی، fetch بدونِ دنبال‌کردنِ ریدایرکت |
| `checks.go` | خودِ چک‌ها (هر چک یه تابع) |
| `report.go` | ساختار Finding، چاپِ متنی و JSON و HTML، خلاصه‌ی تعدادها، رنگ‌ها |
| `checks_test.go` | تست‌ها با سرورِ مجازی |
