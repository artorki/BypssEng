# BypssEng 3.2.0

BypssEng is a Python network diagnostic and proxy manager. It compares direct HTTPS access, resolver behavior, transport reachability and transfer speed. It can select a verified proxy, monitor it and try a replacement if it fails. Measurements describe observable symptoms. They cannot establish the operator or intent behind a restriction.

## Quick start

Use Python 3.11 or newer. The Windows build was tested on x64.

```powershell
python -m pip install -e ".[dev]"
python BypssEng.py --diagnose-only
```

Diagnostics contact public test services and download bounded samples. For proxy operation, download the [pinned Xray Windows x64 release](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) and run the following from the project directory.

```powershell
python -m bypsseng.install_xray .\Xray-windows-64.zip
python BypssEng.py --self-test
```

Store your own configuration in `bypsseng/Data/cnfg.json` for a source checkout or `~/.bypsseng/cnfg.json` for an installation. Keep it private. See [configuration and operations](OPERATIONS.md) for the schema, trust settings and supported protocols. No working accounts or proxy binaries are included in the source tree.

```powershell
python -m bypsseng.field --live --jobs 1 --output bypsseng/Data/check.json
python run_dashboard.py
```

The field command uses isolated loopback ports and leaves Windows proxy settings untouched. Add `--verify-failover` to exercise two distinct passing hosts. The dashboard starts normal operation, which may change system proxy settings. Use Ctrl+C in the console for a clean exit.

## Verification

```powershell
python -m pytest -q
python -m validation.offline --fault protocols --output bypsseng/Data/protocols.json
python -m validation.offline --fault pair --output bypsseng/Data/pair.json
```

The controlled protocol and failover tests require the pinned core. Use a new output filename for each run. The [release notes](CHANGELOG.md) describe what was verified and what remains untested. See [Windows build instructions](OPERATIONS.md) for packaging.

## راهنمای فارسی

برای بررسی شبکه بدون تغییر تنظیمات پروکسی، دستور `python BypssEng.py --diagnose-only` را اجرا کنید. برای اتصال، هستهٔ Xray را مطابق راهنمای بالا نصب کنید و کانفیگ شخصی را در `bypsseng/Data/cnfg.json` قرار دهید. برای باز کردن پنل محلی از `python run_dashboard.py` استفاده کنید. برای خروج و بازیابی تنظیمات، در پنجرهٔ برنامه Ctrl+C را بزنید. فایل کانفیگ و گزارش‌های شخصی را در گیت منتشر نکنید.
