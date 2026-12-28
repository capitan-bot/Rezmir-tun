# انتشار Rezmir روی GitHub
مخزن موردنظر: https://github.com/capitan-bot/Rezmir-tun

ZIP را در فایل‌های Codespace مربوط به مخزن قرار دهید و از ریشه مخزن استخراج کنید:
```bash
unzip -o Rezmir-GitHub-v0.7.0.zip
```
این دستور فایل‌های هم‌نام را جایگزین می‌کند؛ فقط در مخزن موردنظر و پس از گرفتن پشتیبان اجرا شود.
ZIP را از ریشه مخزن حذف کنید یا خارج از Git نگه دارید. تغییرات را بررسی کنید (git status) و commit/push کنید.
پس از انتشار سورس در GitHub، روی VPS دارای systemd و پیش‌نیازهای نصب:
```bash
git clone https://github.com/capitan-bot/Rezmir-tun.git && cd Rezmir-tun && bash setup.sh
```
نصب‌گر تعاملی است؛ نقش Panel یا Agent را انتخاب کنید. نصب سورس به Rust/Cargo و ابزارهای ساخت نیاز دارد. مخزن خصوصی نیازمند دسترسی GitHub از قبل است. این دستور در Codespace برای نصب VPS اجرا نمی‌شود.
راهنمای اصلی PHASE6-FA.md و PANEL-FA.md. گواهی TLS داده و قواعد فایروال نیازمند آماده‌سازی جداگانه هستند. هیچ توکن یا کلید خصوصی را GitHub نکنید.
