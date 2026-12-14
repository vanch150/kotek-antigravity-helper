# Kotek Antigravity Helper

Официальный подключаемый модуль-компаньон для **[Zapret2 Kotek](https://github.com/vanch150/zapret2-kotek)** (Windows 10/11).

Снимает локальную проверку региона (`eligibility`) в клиентах **Google Antigravity** (IDE, Manager, CLI, Extension) для российских Google-аккаунтов — на чистом **PowerShell 5.1 + встроенном C# 5**, без Python и сторонних зависимостей.

## Зачем нужен этот модуль

У доступа к Google Antigravity из РФ два барьера:
1. **Сетевой (GeoIP / DPI)** — решается в основном `zapret2-kotek` через раздел **«Обход ИИ» → `Google Antigravity`** (Windows NRPT + SmartDNS).
2. **Локальная проверка аккаунта в клиенте** — решается этим модулем. Он вынесен в отдельный репозиторий, чтобы основной `zapret2-kotek` не ловил ложные срабатывания Windows Defender / SmartScreen.

## Установка в 3 шага (через мастер Zapret2 Kotek)

1. Скачай свежий **`kotek-antigravity-helper-vX.Y.Z.zip`** со страницы [Releases](https://github.com/vanch150/kotek-antigravity-helper/releases/latest).
2. В **Zapret2 Kotek** открой **«Обход ИИ» → «Сервисы ▾»**, поставь галочку **Google Antigravity** и нажми **«Пошаговая настройка →»**.
3. На Шаге 2 нажми **«2. Указать скачанный ZIP...»** — Котек сам распакует модуль в `modules\antigravity\` и переведёт тебя на Шаг 3 для применения патча.

*(Также модуль можно запускать автономно двойным кликом по `!_START_ANTIGRAVITY_HELPER.bat`.)*

## Безопасность и откат

* Сканирует **только исполняемые секции PE** (`IMAGE_SCN_MEM_EXECUTE`) и срабатывает строго при **1 уникальном совпадении** (fail-closed).
* Перед записью создаёт резервную копию **`*.agybak`** с проверкой SHA-256 и чистит V8-кэш IDE (`CachedData`, `Code Cache\js`).
* Полный откат к оригинальным файлам — одной кнопкой **«Откатить (.agybak)»** на Шаге 3.
* Актуальные `signatures.json` подтягиваются автоматически с GitHub при каждом запуске.

## Новое в v0.4.2

* **Встроенный вход для Google AI Pro (`-Action login-pro` / `tier-fix`):** решает ошибку экрана `Select plan` (`free-tier: UNSUPPORTED_LOCATION`) для аккаунтов с активной подпиской **Google AI Pro (`standard-tier`)**. На время входа поднимает временный локальный `mitmdump` строго для `(daily-)?cloudcode-pa.googleapis.com` (с автопоиском `mitmdump.exe` в `AppData\Roaming\Python\*\Scripts` и автоустановкой через `pip`), убирает `ineligibleTiers` из `loadCodeAssist`, завершает авторизацию на `standard-tier`, сохраняет токен в `gemini:antigravity` + DPAPI-бэкап и сразу останавливает прокси.

## Новое в v0.4.1

* **Автопроверка и сброс залипшего входа (`gemini:antigravity`):** модуль проверяет наличие токена в Windows Credential Manager (`[AG_CRED=present|missing]`, `[AG_BACKUP=present|missing]`), автоматически чистит залипший токен и кэш окна входа (`Cache`, `Code Cache`, `Session Storage`, `CachedData` — без удаления проектов и чатов) перед входом через CLI (`-Action relogin`).
* **Защищённый бэкап и перенос рабочей сессии между ПК:**
  * Локальный автобэкап сессии `gemini:antigravity` через Windows DPAPI (`CurrentUser`, `-Action backup-session` / `-Action restore-session`) — спасает от экрана `Select plan` после неудачной попытки сменить аккаунт.
  * Перенос рабочей сессии с одного ПК на другой в зашифрованном паролем файле `.agysess` (`AES-256-CBC + HMAC-SHA256`, `-Action export-session` / `-Action import-session`).

## Новое в v0.4.0

* Диагностика и вход Google (`antigravity_signin.ps1`): `-Action diagnose` разбирает журнал последнего входа (`[AG_LOGIN=region|verify|success|...]`), `-Action login` выполняет авторизацию через официальный подписанный Google CLI с проверкой SHA-512 и Authenticode.
* Один проход сканирования и двойной патч `agy.exe` (`cli` + `extension`): исправлена перезапись `.agybak` при наличии обоих гейтов, снижен расход памяти и I/O (чтение только исполняемых секций и точечная запись патча).
* Таймаут 8 с и проверка схемы `schema_version = 2` при онлайн-синхронизации `signatures.json`, честные коды возврата (`EXIT 1` при ошибках патча/отката), очистка кэша V8 в `%APPDATA%\Antigravity`.

## Новое в v0.3.1

* Поддержка **Antigravity Manager 2.40.0+** (`language_server.exe`, `disp32 [rsp+0x90]`) и **Antigravity CLI 1.5.29 / 1.5.30+** (`+0xa8/+0x60`) с сохранением обратной совместимости с 2.38.0 / 1.5.28.
* MultiGate-логика в `antigravity_helper.ps1`: при наличии нескольких правил на один компонент (для разных версий) больше не выводятся ложные предупреждения для несовпавших версий.

## Новое в v0.3.0

* `-Action close` — мягко закрывает окна `Antigravity*` и завершает процессы `Antigravity*`, `agy`, `language_server*`.
* `-ForceClose` — принудительно закрывает запущенные процессы Antigravity перед `-Action patch` или `-Action restore`.
* `-Action status -Offline` — быстрая проверка статуса без сетевого запроса к `signatures.json`.
* `Find-AntigravityLauncherExe` — автопоиск исполняемого файла лаунчера (`Antigravity.exe` / `Antigravity IDE.exe`) по стандартным папкам и реестру Windows.

## Инструменты автора (`dev/`)

* `dev\SYNC_SIGNATURES.bat` — в 1 клик синхронизирует свежие Windows x64/JS-сигнатуры из [QNIX-Dev/eligibility-antigravity-patcher](https://github.com/QNIX-Dev/eligibility-antigravity-patcher) в `signatures.json` и предлагает запушить в GitHub.
* `dev\BUILD_RELEASE.bat` — собирает чистый `kotek-antigravity-helper-v0.4.2.zip` (без `dev/`, `runtime/`, `kotek-transport/` и `.git/`) для публикации в GitHub Releases.
