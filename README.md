# REZMIR · رزمیــر

**Independent Rust-based server-to-server tunnel manager**

مدیریت مسیر ورود کاربران در یک سرور و انتقال پورت‌ها به سرویس موجود در سرور خروجی، با پنل فارسی مستقل، تم مشکی/طلایی و روشن، و Agent سبک.

## امکانات نسخه 0.7.0

| بخش | قابلیت |
|---|---|
| مدیریت | پنل TLS، عضویت Agent با دعوت یک‌بارمصرف، مدیریت Entry و Exit |
| تونل‌ها | TCP، TCPMux، WS، WSS، QUIC و KCP؛ جهت Direct یا Reverse |
| ساخت | ویزارد تمام‌صفحه، انتخاب سرورها، چندپورت، TCP/UDP/Both و مرور نهایی |
| عملکرد | Balanced، Ultra Speed، Gaming؛ Turbo (BBR فقط QUIC) |
| چرخه عمر | ویرایش و توقف/شروع گروه، حذف با نام دقیق و تأیید دوم |
| پایش | وضعیت Agent، شمارنده بایت و نشست فعال در Entry، زمان برقراری اتصال |
| محک | وارد کردن گزارش واقعی ابزار benchmark و رتبه‌بندی نتایج |
| تنظیمات | پشتیبان‌گیری و بازیابی، تاریخچه، مدیریت Agent |

## معماری

```text
Users ──> Entry ── authenticated transport ──> Exit ──> existing local service
              ↑                                   ↑
              └────── central panel / Agent ──────┘
```

این پروژه سرویس VPN کاربران را به‌تنهایی نصب نمی‌کند؛ سرویس مقصد باید روی Exit موجود باشد.
عبور از قطع کامل مسیر بین‌المللی تضمین نمی‌شود. IP Spoof در ویزارد مدیریت‌شده غیرفعال است:
هسته‌های خارجی/آزمایشگاهی به مسیر مجاز و تنظیم جداگانه نیاز دارند، و قابلیت جعل IP روی هر شبکه فرض نمی‌شود.

## نصب روی VPS

بعد از انتشار فایل‌ها در مخزن، روی Linux دارای systemd و ابزار ساخت Rust:

```bash
git clone https://github.com/capitan-bot/Rezmir-tun.git && cd Rezmir-tun && bash setup.sh
```

نقش Panel یا Agent را انتخاب کنید. پیش‌نیازهای TLS و مراحل امن عضویت: [PANEL-FA.md](PANEL-FA.md).

- [راهنمای ارتقا و چندپورت](UPGRADE-FA.md)
- [انتشار در GitHub](GITHUB-FA.md)
- [جزئیات ترنسپورت‌ها](TRANSPORTS.md)
- [راهنمای تنظیمات و پشتیبان](PHASE6-FA.md)

## Build / test

```bash
cargo build --release --locked
python3 tests/phase7_groups.py
```

این پروژه مستقل از Kariz است؛ کد، منابع و قالب اختصاصی آن استفاده نشده است.
