# Axela Browser

Портативный браузер для Windows на PySide6 / QtWebEngine со встроенными сетевыми инструментами.

## Возможности

- Вкладки и окно браузера на QtWebEngine (Chromium).
- Встроенный обход DPI на базе Zapret (WinDivert) — `bin/zapret2/winws2.exe`.
- Поддержка VLESS/Xray (`bin/xray.exe`), управление серверами и импорт подписок Happ / V2Ray.
- Локальное хранение профиля и настроек в `axela_data/` (не попадает в репозиторий).
- Автономная сборка `Axela.exe` (PyInstaller, onefile).

## Запуск из исходников

Требования: Windows 10/11 x64, Python 3.12.

```bat
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
run.bat
```

`run.bat` сам выберет `.venv\Scripts\python.exe` (или системный Python).

## Сборка

```bat
build.bat
```

Готовый файл: `dist\Axela.exe`. Для сборки используется `Axela.spec`; в exe включается папка `bin` (xray и zapret).

## Релизы

Готовая сборка для Windows: [Releases](https://github.com/venaclicker/axelabrowser/releases).
