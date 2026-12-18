# Kotek Antigravity Helper

Официальный подключаемый модуль-компаньон для **[Zapret2 Kotek](https://github.com/vanch150/zapret2-kotek)** (Windows 10/11).

Снимает локальную проверку региона (`eligibility`) и отказ экрана `Select plan` (`ineligibleTiers`) в клиентах **Google Antigravity** (Manager 2.41+, IDE, CLI, Extension) для российских Google-аккаунтов — на чистом **PowerShell 5.1 + встроенном C# 5**, без Python и сторонних зависимостей.

## Зачем нужен этот модуль

У доступа к Google Antigravity из РФ два барьера:
1. **Сетевой (GeoIP / DPI)** — решается в основном `zapret2-kotek` через раздел **«Обход ИИ» → `Google Antigravity`** (Windows NRPT + SmartDNS) или свой VPN.
2. **Локальная проверка аккаунта и полей `ineligibleTiers` в клиенте** — решается этим модулем. Он вынесен в отдельный репозиторий, чтобы основной `zapret2-kotek` не ловил ложные срабатывания Windows Defender / SmartScreen.

## Установка в 3 шага (через мастер Zapret2 Kotek)

1. Скачай свежий **`kotek-antigravity-helper-v0.5.1.zip`** со страницы [Releases](https://github.com/vanch150/kotek-antigravity-helper/releases/latest).
2. В **Zapret2 Kotek** открой **«Главная → Telegram и Нейросети (ИИ) → Google Antigravity → Обзор → Настройки модуля»**.
3. На Шаге 2 нажми **«2. Указать ZIP...»** — Котек сам распакует модуль в `modules\antigravity\` и переведёт тебя на Шаг 3 для применения патча.

*(Также модуль можно запускать автономно двойным кликом по `!_START_ANTIGRAVITY_HELPER.bat`.)*

## Безопасность и откат

* **Основной метод (`proto_field`):** равнодлинная замена ASCII-поля protobuf/JSON (`ineligible` → `inexigible`, 10 → 10 байт) только в валидных PE-бинарниках с маркером `ineligible_tiers`. Не меняет машинный код, размер файла и релокации; переживает смены компилятора Go и сдвиги стека в новых версиях Antigravity (2.41.1+).
* **Автоматический резерв (`GoGate` через `gopclntab`):** если в будущем билде Google переименует protobuf-поле, хелпер автоматически переходит на регистро- и стеко-независимый семантический патч функций `PersonalAuthValidator.Validate` / `handleAuthResult.func1` (строго при 1 уникальном совпадении, fail-closed; также доступен принудительно через `-IncludeCodeGate`).
* Перед записью создаёт резервную копию **`*.agybak`** с проверкой SHA-256 и пишет файл атомарно через временный файл рядом.
* Полный откат к оригинальным файлам — одной кнопкой **«Откатить (.agybak)»** на Шаге 3 (работает даже без `.agybak` через байт-в-байт обратную замену `inexigible` → `ineligible`).
* Актуальные `signatures.json` подтягиваются автоматически с GitHub при запуске `-Action patch`.

## Новое в v0.5.1

* **Защита локальной резервной копии сессии (`antigravity_helper.ps1`):** при командах `diagnose`, `status` и `patch` резервная копия `session.dpapi` обновляется только после успешного входа или если её ещё нет. Неудачный вход не перезапишет рабочую копию.
* **Проверка записей при импорте сессии (`antigravity_signin.ps1`):** восстановление и импорт `.agysess` принимают только допустимые записи диспетчера учётных данных Windows (`gemini:antigravity-unified` и `gemini:antigravity`). Пустой или повреждённый контейнер отклоняется с ошибкой вместо записи сырых данных.
* **Однократная замена в JS-патче (`antigravity_helper.ps1`):** в `Invoke-JsRegexPatch` исправлен вызов замены: вместо `[regex]::Replace(..., 1)` используется `([regex]::new($Rule.find)).Replace($txt, $Rule.replace, 1)`, чтобы заменять только первое совпадение.

## Новое в v0.5.0

* **Универсальный патч под Antigravity 2.41.1 и последующие версии (`proto_field`, по мотивам `confeden/Antigravity`):** равнодлинное переименование protobuf/JSON-поля `ineligible` → `inexigible` в `language_server*.exe`, `agy.exe` и `.gemini\bin\agy.exe`. Убирает ошибку `Select plan` / `0 доступных тарифов` (`ineligibleTiers: UNSUPPORTED_LOCATION`) без `mitmproxy`, не зависит от архитектуры и стековых смещений компилятора Go, полностью совместим с уже пропатченными файлами и откатывается даже без `.agybak`.
* **Встроенный C# 5 парсер `gopclntab` и семантический `GoGate` (по мотивам `QNIX-Dev`):** автоматический резерв на случай переименования protobuf-полей в будущих версиях (`PersonalAuthValidator.Validate` и `handleAuthResult.func1` с проверкой адреса `IneligibilityFromResult`, независимо от регистров и `[rsp+disp]`). Также добавлены `pe_hex`-фоллбэки для 2.41.1 (`rsp+0x88`) с сохранением `schema_version: 2`.
* **Архитектура Desktop v2.4+ (`main.js`):** модульный Electron `main.js` без legacy-авторизации корректно пропускается без ложных предупреждений.
* **Поддержка `gemini:antigravity-unified` (2.41.1+):** статус, сброс залипшего входа, локальный DPAPI-бэкап и перенос `.agysess` в `antigravity_signin.ps1` теперь работают с обоими ключами Windows Credential Manager (`gemini:antigravity-unified` и `gemini:antigravity`).
* **Обновлён `dev/sync_signatures.ps1`:** синхронизирует и `proto_field` из `confeden/Antigravity`, и символы `GoGate` + `IDE_RE` из `QNIX-Dev/eligibility-antigravity-patcher`.

## Новое в v0.4.2

* **Встроенный вход для Google AI Pro (`-Action login-pro` / `tier-fix`):** поднимает временный локальный `mitmdump` строго для `(daily-)?cloudcode-pa.googleapis.com` для аккаунтов с активной подпиской **Google AI Pro (`standard-tier`)**.

## Новое в v0.4.1

* **Автопроверка и сброс залипшего входа:** проверка токена в Windows Credential Manager (`[AG_CRED=present|missing]`, `[AG_BACKUP=present|missing]`), очистка залипшего токена и кэша окна входа (`-Action relogin`).
* **Защищённый бэкап и перенос рабочей сессии между ПК:** локальный DPAPI-бэкап (`-Action backup-session` / `-Action restore-session`) и зашифрованный паролем `.agysess` (`AES-256-CBC + HMAC-SHA256`, `-Action export-session` / `-Action import-session`).

## Новое в v0.4.0

* Диагностика и вход Google (`antigravity_signin.ps1`), один проход сканирования и двойной патч `agy.exe`, проверка схемы `signatures.json` и честные коды возврата (`EXIT 1`).

## Инструменты автора (`dev/`)

* `dev\SYNC_SIGNATURES.bat` — синхронизирует `proto_field`, символы `GoGate` и `IDE_RE` в `signatures.json`.
* `dev\BUILD_RELEASE.bat` — собирает чистый `kotek-antigravity-helper-v0.5.1.zip` (без `dev/`, `runtime/`, `kotek-transport/` и `.git/`) для публикации в GitHub Releases.
