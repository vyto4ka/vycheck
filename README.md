# vycheck

Бесследный CLI-инструмент диагностики серверов под VPN-ноды (VLESS/Reality, Xray, Sing-box, Remnawave, Marzban, WireGuard, Hysteria2). Проверяет реальную геопозицию IP (включая внутреннюю базу Google и «прогрев» подсетей), чистоту адреса по риск-базам и DNSBL, маршрутизацию по автономным системам до мировых сетей и провайдеров РФ, пропускную способность канала до узлов Европы и России, параметры ядра (`BBR + fq`, буферы UDP) и реально выделенные ресурсы процессора, памяти и диска.

Работает единым статическим бинарём (`CGO_ENABLED=0`, `linux/amd64` и `linux/arm64`) без установки системных пакетов (`mtr`, `dig`, `jq`, `iperf3`, `fio`, `sysbench` не требуются) и не оставляет после себя ни одного файла на диске.

## Быстрый бесследный запуск

Интерактивный выбор режима в терминале (`min` / `med` / `full`):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vyto4ka/vycheck/main/scripts/vycheck.sh)
```

Прямой запуск нужного режима без меню:

```bash
# Минимальный скрининг (~6 сек): БД Google, консенсус GeoIP, сервисы и ИИ, DNS v4/v6, срез ASN
bash <(curl -fsSL https://raw.githubusercontent.com/vyto4ka/vycheck/main/scripts/vycheck.sh) -m min

# Средний сетевой аудит (~45 сек): риск-базы + DNSBL, read-only аудит BBR/UDP, полные трассы и скорость ЕС + РФ
bash <(curl -fsSL https://raw.githubusercontent.com/vyto4ka/vycheck/main/scripts/vycheck.sh) -m med

# Полный аудит (~85 сек): вся сеть + паспорт железа, % выделенного ядра CPU, steal%, крипто VPN, RAM и диск
bash <(curl -fsSL https://raw.githubusercontent.com/vyto4ka/vycheck/main/scripts/vycheck.sh) -m full
```

## Что проверяется по режимам

### 1. Минимальный (`-m min`)
- **Выходной IPv4/IPv6 и искажения среды:** публичный адрес, `PTR (rDNS)`, анонс BGP и номер автономной системы (`Team Cymru`), детект локальных туннелей (`tun`/`wg`), `NAT`, `Fake-IP` (`198.18.0.0/15`) и прозрачного перехвата `UDP/53` (`which.opendns.com`).
- **Внутренняя гео-база Google (приоритетный блок):** одновременный опрос без авторизации с `SOCS`-кукой по 5 срезам Google (`Google Core / Gemini` + RPC `batchexecute K4WWud`, поисковая локаль `www.google.com`, витрина `play.google.com`, `YouTube InnerTube GL` и физический кэш-кластер `Google Edge GGC` по коду аэропорта IATA). Автоматически выявляет `Google DB Drift` («прогретые» IP, переехавшие внутри БД Google в `RU` при сохранении европейского GeoIP в `RIPE`/`MaxMind`).
- **Консенсус GeoIP и базовая чистота IP:** сверка 15 независимых баз (`RIPE RDAP`, `MaxMind`, `IPinfo`, `Cloudflare`, `ipregistry`, `ipapi.is`, `ipapi.co`, `ipwho.is`, `ipquery.io`, `country.is`, `geojs.io`, `ip-api.com`, `iplocation.com`, `2ip.io`, `Netflix Open Connect`), проверка типа подсети (`ISP / Double-ISP` против `Hosting`) и базового индекса риска.
- **Доступность сервисов и ИИ без логина:** `Google Search Captcha`, `Cloudflare Edge`, `YouTube Premium`, `YouTube Music`, двухшаговый тест `Netflix` (`Full` против `Originals Only`), `TikTok`, `Spotify`, `Twitch`, `Reddit` (гостевой доступ без бана подсети), `Instagram`, раздельные гейты `ChatGPT Web` и `ChatGPT Mobile/iOS`, `OpenAI API`, `Claude / Anthropic`, `Google Gemini`, `Google NotebookLM`, `DeepSeek API`, `Steam`, `PlayStation`, `JetBrains`, `Apple`, `GitHub`.
- **Пинг популярных DNS по IPv4 и IPv6:** замер `UDP/53` (`min`, `avg`, `jitter`, `loss%`) и `DoT/853` до `Cloudflare`, `Google`, `Quad9`, `OpenDNS`, `AdGuard`, `Yandex DNS` и системного резолвера.
- **Срез маршрутов по автономкам:** быстрый `MTR` (raw ICMP с автоматическим фолбэком на TCP при запуске без `root` / `CAP_NET_RAW`) до опорных мировых сетей и РФ.

### 2. Средний (`-m med`)
Включает все проверки `min` и добавляет:
- **Глубокий аудит репутации IP и DNSBL:** агрегация оценок `proxycheck.io`, `ipapi.is`, `Scamalytics`, `ipquery.io` и прямой параллельный опрос 24 антиспам/абьюз-зон `DNSBL` встроенным резолвером (с фильтрацией служебных ответов `127.255.255.*`).
- **Аудит сетевого стека ОС (строго `read-only`):** проверка `tcp_congestion_control` (`bbr`), `default_qdisc` (`fq`), буферов `rmem_max` / `wmem_max` под `QUIC` / `Hysteria2`, `MTU`, `ip_forward` и статуса исходящего порта `25` с готовыми командами для ручной настройки.
- **Полная карта трассировки по автономкам:** 24 цели (глобальные облака и CDN, все датацентры `Telegram DC1`–`DC5`, российские операторы `Ростелеком`, `МТС`, `ЭР-Телеком`, `ТТК`, `Яндекс`, `VK / Selectel`), расчёт базовой задержки площадки (`floor`), детекция транзитов Tier-1 и трансграничных стыков (`RETN`, `Rascom`, `DATAIX`).
- **Замеры скорости до Европы и РФ:** нативный Go-клиент `iperf3` (многопоточный `Download` и `Upload` с автоподбором свободного порта и резервных узлов во Франкфурте, Амстердаме, Хельсинки/Вене, Париже/Лондоне, Москве, Санкт-Петербурге, Поволжье и на Урале/Сибири) плюс контрольный замер по `HTTPS:443` и чтение счётчика `TCP Retransmits` из `TCP_INFO`.

### 3. Полный (`-m full`)
Включает все проверки `med` и добавляет:
- **Паспорт железа и виртуализации:** модель и кэш CPU, аппаратные криптофлаги (`AES-NI`, `VAES`, `PCLMULQDQ`, `PMULL`, `AVX2`), тип гипервизора (`KVM`, `QEMU`, `LXC`, `OpenVZ`, `Xen`, `Dedicated`), память и разделы.
- **Оценка реально выделенного CPU и шифрования VPN:** однопоточный и многопоточный расчёт простых чисел (`max-prime=20000`), параллельный замер `CPU Steal (%st)` по `/proc/stat`, чтение квот `cgroup v1/v2`, сопоставление с эталоном обнаруженной архитектуры CPU и прикладной замер пропускной способности `AES-128-GCM` и `ChaCha20-Poly1305` в Гбит/с.
- **Память и бесследный тест диска:** замер пропускной способности ОЗУ и `O_DIRECT` тест накопителя (`4K` и `64K` случайное чтение/запись 50/50 с `IOPS`, плюс `1M` последовательная скорость) через безымянный ядровой inode `O_TMPFILE`.

## Механика бесследной работы

1. Лаунчер `scripts/vycheck.sh` выбирает каталог в `tmpfs` (`/dev/shm` или `/run/user/$UID` с проверкой отсутствия флага `noexec`), сверяет контрольную сумму `SHA-256` и запускает бинарь с флагом `--self-unlink`.
2. В первую миллисекунду старта `main()` удаляет исполняемый файл и временную директорию с файловой системы, продолжая выполнение из оперативной памяти.
3. Тест диска в режиме `full` открывает безымянный inode через `openat(..., O_TMPFILE | O_RDWR | O_DIRECT)`: запись не создаёт имени файла в каталоге и автоматически освобождается ядром Linux при закрытии дескриптора даже в случае `kill -9` или обрыва SSH.

## Флаги командной строки

```text
  -m, --mode min|med|full   Режим проверки (меню выбора в TTY, иначе min)
  -l, --lang ru|en          Язык вывода (по умолчанию: ru)
  -4, --ipv4                Проверять только IPv4
  -6, --ipv6                Проверять только IPv6
  -i, --interface IF|IP     Привязать сокеты к сетевому интерфейсу или локальному IP
      --expect-country CC   Сверить регион с заявленным хостером (например, DE)
      --mask                Скрыть последние октеты IP для публикации скриншотов
  -d, --detail              Показать пошаговую таблицу хопов MTR
  -j, --json                Вывести отчёт в формате JSON
  -t, --timeout SEC         Таймаут сетевого запроса в секундах (по умолчанию: 7)
  -q, --quiet               Скрыть строку прогресса
  -v, --version             Показать версию
  -h, --help                Показать справку
```

## Локальная сборка и разработка

```bash
make build
make test
make lint
```
