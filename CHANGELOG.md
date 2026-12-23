## 2.10.0 — production foundations и расширение платформы

- Production HTTPS через Caddy (`--profile production`): локальные сертификаты, HTTP→HTTPS redirect, HSTS и secure headers.
- Session hardening: ротация refresh и CSRF, отзыв всех сессий, cleanup истёкших сессий.
- Optional PostgreSQL runtime backend с dialect translation, Alembic migrations и SQLite export.
- Redis, OTLP Collector, Kubernetes/Helm и enterprise Compose profiles.
- Non-root Docker runtime, apt upgrade, Trivy `--ignore-unfixed`, gitleaks, pip-audit, CycloneDX SBOM в CI.
- Постепенное разделение `server.py` на API-адаптеры: health, auth, settings, backup.
- Вкладка «Сисадмин» переименована в «Контроль инфраструктуры» при сохранении route `sysadmin`.
- Все 17 вкладок пересняты; IP, MAC и токены скрыты в скриншотах; удалены устаревшие mesh-скриншоты.
- Обновлены docs: `docs/SESSIONS.md`, `docs/POSTGRES-RUNTIME.md`, `deploy/production/README.md`.
- Исправлен CI: mobile overflow аудита и доступ Prometheus/Trivy.

## 2.9.0 — визуальная доводка и проверенные сессии

- Кластер: экран показывает состояние кворума/деградации/ошибки, число шлюзов,
  время проверки и задержку ответа, автообновление и инструкцию по env при
  отсутствии настройки.
- RBAC на GET: роли `viewer` запрещены `settings`, `selftest`, `backuplist`, `audit`.
- Swagger UI `/api/docs` переведён на локальные ассеты без внешнего CDN.
- SNMPv3 переведён на официальный `pysnmp` 7 (asyncio), предупреждение
  `pysnmp-lextudio` при импорте устранено.
- Docker: локальные gitignored-секреты observability создаются скриптом
  `deploy/observability/init_secrets.py`; контракт Compose проверяется тестами.
- Вкладка «История»: графики на всю ширину, оси, легенда, подсказки, сводка (было в 2.8.0).
- Вкладка «Сисадмин»: заглушки-скелетоны вместо «нет данных», явные сообщения об ожидании статистики.
- Инфраструктура: спарклайн и быстрые действия в карточке, сортировка таблицы, зебра строк.
- Аномалии: фильтры по типу, сворачивание старых записей, подтверждение переобучения, иконки.
- Общее: адаптивность, индикаторы загрузки, унификация кнопок.
- Безопасность: сессии с коротким access-токеном и refresh (флаг `auth.sessions_enabled`), персистентный бан, защита учётных данных в настройках.

## 2.7.1 — Установка в Linux Mint

- Отдельный install_mint.sh для Mint 22.x / базы Ubuntu 24.04: системные пакеты через sudo apt, Python только в venv, без замены Python ОС и добавления PPA.
- Русское описание ярлыка в меню, копия на рабочий стол через XDG и графическое сообщение об ошибке запуска через zenity.
- Проверка ОС и Python, режим --check без изменений, сохранение существующих настроек.
- Linux VM job закреплён на Ubuntu 24.04 и использует Mint-установщик. Полный сеанс Cinnamon отдельно не проверялся.

## 2.7.0 — Linux, запуск с рабочего стола и LAN

- Установщик Linux с venv, .desktop и необязательной systemd user-службой; Windows-ярлык и повторный запуск без дублирования процесса.
- LAN использует реальные маски и выбор интерфейса; физический адаптер предпочитается известным VPN, ping привязан к исходному IP.
- Linux MAC discovery через iproute2 JSON, fallback на arp; кэш соседей не выдаётся за подтверждённый online.
- Сканирование выполняется фоновой задачей без удержания HTTP-запроса; не больше 1024 адресов и 32 параллельных ping.
- Linux VM lab создаёт изолированные namespaces/veth/VPN dummy, проверяет ICMP и ARP при блокировке echo, реальный сервер и восстановление SQLite.
- NETPULSE_NO_BROWSER=1 подавляет серверное автооткрытие браузера; launcher открывает одну вкладку.

## 2.6.0 — Проверяемые резервные копии данных

- Вместо архива каталога программы создаётся согласованный SQLite Backup API снимок вместе с сохранённым config.json.
- ZIP содержит манифест, размеры и SHA-256; проверяются SQLite integrity_check и формат конфигурации.
- CLI создаёт, проверяет и восстанавливает копии в новый каталог без перезаписи существующих данных.
- Создание и проверка архива из настроек выполняются в фоновых задачах с контролем прав администратора.
- Неуспешный автобэкап не помечается выполненным; удерживается как минимум одна копия, учитывается время файлов.
- Предел распакованных данных — 2 GiB. Секреты окружения, CA, TLS и ключи меша копируются отдельно; DPAPI привязан к исходному профилю Windows.

## 2.5.0 — Операционный центр

- Постоянные карточки устройств: площадка, ответственный, теги и технические окна.
- Инциденты с дедупликацией, порогом двух отказов, восстановлением и журналом действий.
- Мастер подключения MikroTik: проверка TLS и доступа, ссылки на секреты, применение без перезапуска коллектора.
- Необязательные DHCP/ARP/VLAN/PPP/Wi-Fi/health таблицы; API trap корректно дочитывается до конца ответа.
- Alertmanager в Compose, отдельный токен приёма событий, объединение с инцидентами коллектора.
- Ограниченная очередь уведомлений, повторные попытки, история доставки, запрет HTTP webhook и перенаправлений.
- Атомарное сохранение конфигурации, строгие роли, health/readiness, исправлен TTL и обработка недоступности NVD.
- Браузерные сценарии и контейнерная интеграционная проверка включены в CI.
- Физический MikroTik и внешние каналы уведомлений требуют проверки с реальными настройками.

## 2.4.0 — MikroTik и внешняя история метрик

- RouterOS 7 REST и RouterOS 6/7 API-SSL: только чтение, проверка CA, современные и legacy API login.
- Фоновый ограниченный опрос, статус подключения и интерфейсов в веб-интерфейсе; scrape использует кэш.
- Prometheus: корректная группировка/экранирование метрик, отдельный bearer-токен без доступа к API.
- Готовые Compose, Grafana dashboard, правила Prometheus и базовый шаблон Zabbix 7.0.
- Секреты скрыты в ответах настроек; сохранение масок сохраняет существующие секреты, смена токена не ломает текущую сессию.
- Проверка конфигурации MikroTik в `--check`; тесты HTTPS/API-SSL и конфигураций мониторинга.
- Проверено на локальных имитаторах. Физическое оборудование и импорт шаблона в живой Zabbix ожидают проверки.

# Changelog

Формат: Keep a Changelog. Версии семантические.

## [Unreleased]

### Changed
- Вкладка «Сисадмин» переименована в «Контроль инфраструктуры» при сохранении внутреннего route `sysadmin`.
- Начато разделение монолитного `server.py`: добавлены тонкие API-адаптеры `health`, `auth`, `settings` и `backup` с сохранением существующих endpoint-контрактов.

### Added
- Optional PostgreSQL runtime backend with dialect translation and docs.
- PostgreSQL migration foundation: Alembic configuration, initial migration, SQL compatibility helpers and contract tests. SQLite remains active runtime backend.
- PostgreSQL enterprise profile and SQLite export migration contract.
- Redis enterprise profile with Docker secret-backed password.
- OpenTelemetry Collector profile for OTLP traces, metrics and logs.
- Kubernetes Deployment/Service/PVC manifests and Helm chart skeleton.
- Supply-chain CI with pip-audit, SBOM, gitleaks and Trivy.
- Production HTTPS profile: Caddy reverse proxy, local TLS certificates, HTTP-to-HTTPS redirect, HSTS and secure proxy headers.

### Fixed
- Session hardening: refresh and CSRF tokens rotate on refresh, old refresh tokens are invalidated, and active sessions can be revoked for the current user.
- Сессионная авторизация завершает сквозную CSRF-интеграцию: frontend хранит и отправляет `X-CSRF-Token`, очищает access/refresh/CSRF данные при logout и обновляет CSRF-токен при refresh.

### Changed
- Подсистема P2P-меша (`netpulse/p2p_core/`, `netpulse/mesh.py`,
  `rust_engine/`, `start_all.ps1`, вкладка Mesh) удалена. Вместо неё
  используется серверный кластер: горячий резерв телеметрии и журнал,
  реплицируемый через rqlite (`docs/CLUSTER.md`).
- Интерактивная топология сети вынесена в `netpulse/web/topology.js`;
  данные берутся из `/api/map`. Добавлен эндпоинт `/api/clusterstatus`
  и вкладка «Серверный кластер».

### Fixed
- Временные фильтры SQLite: сравнение нормализует формат метки через
  `datetime(timestamp)`, иначе записи с `T` в `isoformat()` попадали
  не в те окна (расширение окон до 24 ч, неверная очистка за 30 дней).
- Прямой вызов `Tracer.trace()` больше не требует флага `_running`.
- Env-переопределения `NETPULSE_*` мапятся в реальные ключи конфига
  (`NETPULSE_WEB_PORT`, `NETPULSE_QUOTA_DAILY_MB` и т.п.).
- Окно детекта скана портов истекает по `ids.window_sec`.
- Публичный `/api/meta` маскирует все секреты конфига.
- Внутренние тексты ошибок не утекают в ответах 500; `/metrics` не
  падает при ошибке рендера; проверка пути статики не пускает «соседа»
  с тем же префиксом.
- Иконка вкладки кластера, порог аномалий и горизонт прогноза AI,
  применение настроек AI без перезапуска, ротация бэкапов с
  относительным путём, статус Self-Healing по всем хостам.
- Добавлены регрессионные тесты `tests/test_bugfixes.py`.

## [2.2.0] — 2026-09-11

### Added
- **Слияние P2P_Core в NetPulse**: пакет `netpulse/p2p_core/` (mesh-сеть
  узлов: `networking/`, `internal_modules/`, `services/`, `node_runner.py`).
  Узлы node0/node1 больше не зависят от копии исходников — единый код меша
  из одного репозитория.
- HMAC-аутентификация меша: `mesh_auth.py` — подпись HELLO по общему
  секрету (`p2p.secret`), проверка подписи при accept (hello_reject для
  невалидных), Hub и ноды используют общий модуль.
- `node_runner.py` — универсальный запускатель узлов P2P_Core.
- `CONTRIBUTORS.md` — учёт совместной разработки с
  [olegs32/P2P_Core](https://github.com/olegs32/P2P_Core).

### Fixed
- Тесты восстановления (9/9): mesh-auth (в т.ч. cross-compat с Hub),
  IP-allowlist, DPAPI-шифрование конфига, BOM-fix, P2P-роуты.
- Git Flow: ветки `main`/`develop`, теги `v2.1.0` и `v2.2.0`.

## [2.0.0] — 2026-08-31

Полный цикл идей сисадмина (см. [IDEAS.md](IDEAS.md)): 19/20 реализовано,
одна идея (Wi-Fi-клиенты) оставлена в бэклоге как требующая оборудования.

### Added — сеть и инвентарь
- `netpulse/l2map.py`: L2-карта по SNMP — Bridge-MIB (`dot1dTpFdbTable`)
  «MAC → порт коммутатора», LLDP-соседи (`lldpRemTable`), таблица `l2_ports`;
  фоновый цикл `np-l2map` (после автоскана ЛС)
- PTR-резолв имён для устройств без hostname (`L2Map.resolve_ptrs()`)
- API: `GET /api/l2map`, `GET /api/ptrs`, `POST /api/l2scan`

### Added — мониторинг и алерты
- Пороговые профили по группам устройств: `quality.profiles`
  (server/router/pc), алерт `PROFILE_LIMIT` в `scan_infra`
- Эскалация не-принятых алертов: `_escalate_loop()`, конфиг `escalate`
  (повтор в Telegram через `unack_min`)
- Прогноз ОЗУ: `ram_forecast()` (наименьшие квадраты по `mem_pct`,
  горизонт до 95%), API `GET /api/ramforecast`
- MTR-«веер» по расписанию: `MTREngine.save_snapshot()` (таблица
  `mtr_history`), `schedule_loop()` — ротация по `mtr.targets`,
  API `GET /api/mtrhistory`

### Added — безопасность
- `netpulse/geo.py`: локальный резолвер IP → страна (без внешних API)
- Гео-карта атак: `geo_attack_map()` по IDS/security-алертам,
  API `GET /api/geomap`
- Авто-diff SNMP-конфигов: `auto_diff()` по `infra_snaps`,
  алерт `CONFIG_CHANGED`
- Whitelist MAC: `lan.trusted_macs` не поднимают `LAN_NEW_DEVICE`
- RBAC: роли `admin`/`viewer` из `web_users`, POST-действия viewer
  блокируются (403, кроме подтверждения алертов/алиасов), `whoami`
  отдаёт роль
- `netpulse/cve.py`: NVD API v2 (без ключа, кэш `sw_cve`, rate-limit
  1.2 c/запрос), API `GET /api/cvestatus`, `POST /api/cvescan`

### Added — удобство и отчётность
- `netpulse/proxmox.py`: интеграция PVE (статус нод/ВМ, таблица
  `proxmox_status`), API `GET /api/proxmox`, `POST /api/proxmoxpoll`
- Конфиг через переменные окружения `NETPULSE_*` и `.env` (поверх
  `config.json`, секреты без правки файла)
- Еженедельный авто-отчёт: `_weekly_report_loop()` — email/Telegram/
  webhook, конфиг `report.weekly`; API `GET /api/reportpdf`
- SLA-доступность узлов: `sla_period(days)` по событиям OFFLINE/ONLINE,
  API `GET /api/sla`
- UI: вкладка «Сисадмин» (SLA, прогноз ОЗУ, L2-порты, гео-карта,
  Proxmox, MTR-история, CVE, лента изменений `/api/audit`)
- Печать топологии на A4 (светлая страница из текущей SVG) — кнопка
  в «Инфраструктуре»

### Changed
- `whoami` возвращает `role`; `_identity()` — кортеж `(имя, роль)`
- `sw.js` → `netpulse-v2`: network-first для статики (старый PWA-кэш
  отдавал устаревший `app.js`)

### Fixed
- `ram_forecast` падал 500 при пустой истории (чтение из кортежей
  `self.history`) — теперь буфер `_ram_hist` в `_tick_loop`
- Таблица `mtr_history` гарантированно создаётся до чтения

## [1.9.0] — 2026-08-25

### Added
- Пользовательские проверки: python-файлы в `custom_checks/*.py`
  (контракт `run() -> {ok, text}`), запуск в цикле сторожа, вкладка результатов
- Grafana-дашборд `grafana/netpulse-dashboard.json` (8 панелей на `/metrics`)
- Per-host метрика `np_host_karma` в Prometheus
- SVG-топология сети во вкладке «Инфраструктура» (шлюз, главный узел, устройства)
- Self-Healing: правила «событие → runbook» с rate-limit и аудитом
- SMART-мониторинг дисков через WMI (CRITICAL при PredictFailure)
- SNMP-снэпшоты + diff конфигурации устройств (`/api/infradiff`)
- Email-алерты (SMTP, stdlib)
- OpenAPI 3.0: `/api/swagger`
- Валидация config.json при загрузке (некорректные значения → default)
- PWA: manifest + service worker (установка на телефон, офлайн-статика)

### Fixed
- Дубль узла «шлюз/роутер» на топологии; наезд подписей на плашку NetPulse
- Свой хост получает LAN IP вместо 127.0.0.1

## [1.7.0] — 2026-08-25

### Added
- Аудит всех мутаций API: append-only `audit_log` (пользователь, IP, действие,
  статус, детали; секреты маскируются), эндпоинт `/api/audit`
- Бэкап config.json перед каждым изменением (`backups/config/`, хранятся 10)
- Ротируемое логирование `logs/netpulse.log` вместо print
- Webhook-канал алертов (Slack/Discord/Mattermost/Teams) — поля в настройках
- `ROADMAP.md` — отложенные предложения с вердиктами
- Идентификация админов `web_admins`, `/api/whoami`, бессрочная сессия
- Брутфорс-защита токена, security-заголовки, анти-CSRF
- Отчёты `/journal.txt`, `/journal.csv`, `/report.txt` под авторизацией

### Changed
- `apply_settings` отказоустойчив: сбой подсистемы не ломает сохранение

## [1.6.0] — 2026-08-24

### Added
- Модуль «Инфраструктура»: роутеры, коммутаторы, серверы; вкладка с типами устройств
- SNMP v2c-клиент на чистом stdlib (sysName, sysDescr, sysUpTime, sysContact, sysLocation, ifNumber)
- Автоклассификация устройств (шлюз → router; SNMP → switch/router/infra; ручной тип приоритетен)
- IDS whitelist (правила process/ports/path) + кнопка «+WL» на находках сканера
- Автоскан подсети по расписанию (`lan.auto_scan_min`)
- Свой MAC в скане ЛС; подсеть и главный узел в статусе вкладки

### Fixed
- MTR: промежуточные хопы больше не показывают 100% потерь (TTL-ответ = ответ)
- Сторож: ping-fallback — живая машина без WinRM не помечается офлайном
- Шлюз по умолчанию определяется по минимальной метрике (Radmin VPN не мешает)
- Сторож заполняет IP хоста при создании

### Security
- Анти-CSRF: POST только `application/json` + `X-Auth`
- Rate-limit: 5 неудачных авторизаций → блок IP на 10 минут + алерт
- Security-заголовки (XFO, nosniff, CSP, Referrer-Policy)
- Отчёты `/journal.txt`, `/journal.csv`, `/report.txt` под авторизацией

## [1.5.0] — 2026-08-24

### Added
- HTTPS (самоподписанный сертификат, `tools/make_cert.ps1`)
- Секреты config.json шифруются Windows DPAPI (`dpapi:...`)
- `web_host` — привязка интерфейса (доступ коллегам из сети)
- Бессрочная сессия администратора (`POST /api/login`, cookie 10 лет)
- `web_admins` — идентификация админов, `/api/whoami`
- Поле «Доступ из сети» в настройках

### Security
- Брутфорс-защита токена, security-заголовки, `compare_digest`

## [1.4.0] — 2026-08-24

### Added
- Карточка машины: RDP-файл, Wake-on-LAN, ping из карточки
- Спарклайн кармы; история health-score (снапшоты раз в 6 ч)
- Виджет дашборда «Парк и журнал»
- Экспорт отчёта TXT (UTF-8 BOM) и CSV для Excel
- Плановые работы с контролем просрочки
- GPO-инвентарь ПО (`/api/gposcript`, `/api/invreport`, поиск «Софт в парке»)
- `/api/selftest` и `/api/meta` (самодиагностика и карта ресурсов)

### Fixed
- Дубль `const fc` ломал весь app.js
- Статика отдаётся с `Cache-Control: no-cache`

## [1.3.0] — 2026-08-24

### Added
- Платформа ИТ-отдела: журнал работ, парк ПК с кармой, сторож ПК (WinRM/WMI),
  runbooks, сторож бэкапов, софт-инвентарь
- Миграция БД v3 (hosts, events, journal, runbook_log, backup_status)
- Вкладки «Журнал» и «Парк ПК», Prometheus-метрики платформы
- Wake-on-LAN с ARP-фолбэком; редактируемые алиасы устройств ЛС

### Fixed
- ARP-парсинг на Windows (MAC через дефис) — устройства теперь сохраняются
- Таблица ЛС показывает базу при открытии, а не только живой скан

## [1.0.0] — 2026-08-24

- Первый публичный релиз: мониторинг трафика, качество связи, диагностика
  (ping/traceroute/MTR/DNS/speedtest), сканер ЛС, IDS, захват пакетов,
  security-сканер, AI-аномалии, web-дашборд (SSE), REST API, Prometheus
- Исправления аудита: NameError в offline-детекте, утечка секретов в git,
  сломанный `admin_ok`, `hmac.compare_digest`, защита `settings` от отключения auth
