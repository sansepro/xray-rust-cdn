# Xray Rust CDN

[![Release](https://img.shields.io/github/v/release/sansepro/xray-rust-cdn?label=release)](https://github.com/sansepro/xray-rust-cdn/releases/latest)
[![Тесты и сборка](https://github.com/sansepro/xray-rust-cdn/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/sansepro/xray-rust-cdn/actions/workflows/release.yml)
[![Linux x86-64](https://img.shields.io/badge/Linux-x86--64-334155)](#build)
[![MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-0891b2)](LICENSE)

Серверное ядро на Rust для **VLESS · XHTTP · packet-up**. Клиент отправляет данные через GET в заголовках или cookie. На сервере один статический файл `xray` для Linux x86-64. Ядро работает напрямую с TLS или за обратным прокси.

[Установка](#remnanode) · [Профиль XHTTP](#xhttp) · [Переменные](#environment) · [Диагностика](#diagnostics) · [Тесты](#tests) · [Сборка](#build) · [Релизы](#release)

| Что нужно | Где найти |
| --- | --- |
| Установить готовое ядро | [Последний релиз](https://github.com/sansepro/xray-rust-cdn/releases/latest) |
| Подключить Remnanode | [compose.yaml](deploy/compose.yaml) · [.env.example](deploy/.env.example) · [nginx.conf](deploy/nginx.conf) |
| Настроить сервер и клиент | [inbound.json](deploy/inbound.json) · [client.json](deploy/client.json) |
| Ограничить скорость | [SPEED_USER и SPEED_CHANNEL](#environment) |

**Совместимость.** Поддерживаются TCP, UDP и XUDP внутри VLESS. Панель может добавлять и удалять пользователей, получать статистику и переоткрывать логи. Реализована часть API Xray. Динамический `RoutingService`, другие транспорты, Vision и режимы XHTTP `stream-up` и `stream-one` недоступны. Перед переходом проверьте профиль на одной ноде.

<a id="remnanode"></a>
## Установка в Remnanode

### 1. Скачайте ядро и проверьте его

Выполните команды на Linux x86-64 из каталога с вашим `compose.yaml`. Для новой установки можно использовать каталог [deploy](deploy). В переменной `TAG` укажите существующий тег из [Releases](https://github.com/sansepro/xray-rust-cdn/releases).

```bash
(
  set -eu
  TAG=v1.0.0
  base="https://github.com/sansepro/xray-rust-cdn/releases/download/$TAG"
  mkdir -p ./xray
  tmp=$(mktemp -d ./xray/.install.XXXXXX)
  trap 'rm -rf "$tmp"' EXIT
  curl -fLsS --retry 3 "$base/xray" -o "$tmp/xray"
  curl -fLsS --retry 3 "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
  (cd "$tmp" && sha256sum --check SHA256SUMS)
  chmod 755 "$tmp/xray"
  "$tmp/xray" version
  if [ -f ./xray/xray ]; then
    cp -p ./xray/xray ./xray/xray.previous
  fi
  mv -T "$tmp/xray" ./xray/xray
)
```

Если каталог уже содержит `xray/xray`, команда сохранит предыдущий файл в `xray/xray.previous`. При ошибке проверки остановитесь до пересоздания контейнера.

### 2. Подключите бинарник к контейнеру

В существующем сервисе `remnanode` добавьте строку в `volumes`. Сохраните остальные тома и настройки панели.

```yaml
services:
  remnanode:
    volumes:
      - "./xray/xray:/usr/local/bin/xray:ro"
```

Для новой установки скопируйте `deploy/.env.example` в `deploy/.env`, задайте порт и ключ ноды. Ограничьте доступ к порту управления адресами панели. Укажите проверенную версию образа через `REMNANODE_IMAGE`, если фиксируете версии. В [nginx.conf](deploy/nginx.conf) замените `cdn.example.com` своим доменом. Положите сертификат и ключ в `ssl/fullchain.pem` и `ssl/privkey.key`. Не публикуйте эти файлы и `.env`.

### 3. Примените профиль и перезапустите сервисы

Добавьте объект из [inbound.json](deploy/inbound.json) в массив `inbounds` профиля панели. Сохраните существующие параметры управления, статистики и совместимые правила маршрутизации. Поле `clients` может оставаться пустым, когда пользователей добавляет панель. Для первого запуска обоих сервисов из примера выполните `docker compose up -d`.

При обновлении файла, подключённого отдельным томом, пересоздайте контейнер. Перезагрузка Nginx обновит адрес upstream после пересоздания ноды.

```bash
docker compose config -q
docker compose up -d --force-recreate remnanode
docker compose exec -T remnanode /usr/local/bin/xray version
docker compose exec -T nginx nginx -t && docker compose exec -T nginx nginx -s reload
docker compose logs --tail=50 remnanode
```

Проверьте, что панель видит ноду, добавила пользователей и получает статистику. Через клиент откройте сайт и проверьте передачу данных в обе стороны.

<details>
<summary>Откат после обновления</summary>

```bash
mv -T ./xray/xray.previous ./xray/xray &&
docker compose up -d --force-recreate remnanode &&
docker compose exec -T nginx nginx -s reload
```

При первом переходе со штатного ядра удалите добавленное монтирование, восстановите предыдущий профиль и пересоздайте контейнер.

</details>

<a id="xhttp"></a>
## Профиль XHTTP

В примере клиент подключается по TLS к CDN или Nginx. Nginx передаёт HTTP/1.1 внутри сети Compose на `remnanode:8443`. Статический IP контейнера не требуется. Порт 8443 остаётся внутри сети. При работе без CDN клиент подключается к тому же Nginx по домену сертификата.

| Участок | Настройка |
| --- | --- |
| Клиент | В [client.json](deploy/client.json) замените домен в `address`, `host`, `serverName` и тестовый UUID в `users[].id`. Сохраните весь блок `extra`. |
| CDN | Разрешите GET, передавайте query и заголовки целиком, отключите кэширование и преобразование ответов для `/xhttp`. Направляйте запросы одной сессии на один экземпляр ядра. |
| Nginx | При использовании своего конфига перенесите `upstream remnanode-xhttp`, `large_client_header_buffers` и `location ^~ /xhttp` из [примера](deploy/nginx.conf). |
| Ядро | В общей сети Compose используйте `listen: 0.0.0.0`, порт `8443` и `security: none`. TLS завершается перед ядром. |
| Прямое подключение к ядру | Задайте серверу `security: tls`, сертификат и ключ в `tlsSettings.certificates`. При `network_mode: host` настройте адрес upstream на хосте. Для публичного порта включите TLS и проверьте правила сетевого доступа. |

На обеих сторонах совпадают `path`, `mode`, размещение и ключи полей. По умолчанию в примерах ID передаётся как `?v=…`, номер пакета как `&p=…`, полезная нагрузка в `Rand-0`, `Rand-1` и следующих заголовках. Для cookie измените `uplinkDataPlacement` на `cookie` с обеих сторон. Используйте случайные длинные ID сессий.

Пакет в 32 КиБ после Base64URL занимает около 43 КиБ плюс служебные заголовки. `uplinkChunkSize` управляет размером фрагмента. Для уменьшения всего запроса уменьшите `scMaxEachPostBytes` на клиенте. Проверьте лимиты каждого промежуточного узла, особенно на длину одного поля Cookie. Пропускная способность зависит от задержки, числа GET и ограничений CDN.

<a id="environment"></a>
## Переменные окружения

Ядро читает настройки при запуске. Для обычной установки все переменные ядра можно оставить незаданными. В готовом [Compose](deploy/compose.yaml) значения скорости берутся из `.env`. Для остальных настроек добавьте нужные строки в `services.remnanode.environment` и пересоздайте контейнер.

| Переменная ядра | По умолчанию | Назначение |
| --- | --- | --- |
| `SPEED_USER` | `0` | Целые Мбит/с на UUID суммарно по всем его соединениям и входящим профилям процесса. |
| `SPEED_CHANNEL` | `0` | Целые Мбит/с на весь процесс. У каждого экземпляра ядра свой канал. |
| `ORIGIN_CDN_SESSION_SCOPE` | `peer` | `peer` или `client`. Выбор привязки сессии за доверенным прокси описан ниже. |
| `ORIGIN_CDN_DIAGNOSTICS` | `0` | `0` выключено, `1` сводка за 5 секунд, `2` подробная сводка каждую секунду. |
| `ORIGIN_CDN_HTTP_FROM` | не задана | Разрешённые IP или CIDR через запятую для внешнего HTTP без TLS. Проверяется непосредственный источник TCP. Сети `/0` запрещены. |
| `ORIGIN_CDN_PROXIES` | нет доверенных прокси | Список доверенных CIDR через запятую для разбора `X-Forwarded-For`. Для одного IPv4 используйте `/32`. |
| `ORIGIN_DEBUG` | `0` | `1` включает подробные ошибки соединений в stderr. Включайте временно. |
| `XRAY_LOCATION_ASSET` | каталог бинарника | Путь к `geoip.dat` и `geosite.dat`. Встроена только категория [PRIVATE](data/SOURCES.md). |
| `TOKIO_WORKER_THREADS` | автоматически | Положительное число рабочих потоков Tokio. Оставьте автоматический выбор, если нет причины его менять. |

**Пример ограничения скорости.** С этими настройками один UUID может одновременно отправлять до 25 Мбит/с и получать до 25 Мбит/с. Все пользователи вместе делят 500 Мбит/с отдельно в каждом направлении. Учитываются данные VLESS. Сетевые заголовки и кодирование GET увеличивают фактический расход трафика. Ноль отключает соответствующий лимит.

```yaml
environment:
  NODE_PORT: "${REMNANODE_PORT}"
  SECRET_KEY: "${REMNANODE_KEY}"
  SPEED_USER: "25"
  SPEED_CHANNEL: "500"
```

`NODE_PORT` и `SECRET_KEY` относятся к Remnanode. В примере они получают значения из `REMNANODE_PORT` и `REMNANODE_KEY`.

<details>
<summary>Как работает привязка XHTTP-сессии</summary>

Без доверенных прокси ключ состоит из IP непосредственного TCP-узла и ID сессии. Порт соединения может меняться. Для одного Nginx в Docker оставьте настройки по умолчанию.

Если указан `ORIGIN_CDN_PROXIES`, ядро разбирает цепочку XFF справа налево до первого недоверенного адреса. Для доверенного прокси на loopback режим `peer` сохраняет привязку к адресу прокси при смене XFF, а `client` использует полученный IP клиента. За доверенным прокси вне loopback при наличии такого адреса оба режима используют его. Если XFF отсутствует, доверенные прокси вне локального режима могут разделять сессию с ID длиной от 22 символов.

Доверяйте только контролируемым узлам, которые корректно формируют XFF. Ограничение входа по IP задаётся отдельно через `ORIGIN_CDN_HTTP_FROM`.

</details>

<a id="diagnostics"></a>
## Диагностика

| Признак | Что проверить |
| --- | --- |
| Клиент показывает н/д | Сопоставьте UUID с активным пользователем, домен, TLS, путь, `extra` и тег inbound. Обычный GET без ID и VLESS не проверяет работоспособность туннеля. |
| HTTP 400, 413 или 431 | Проверьте размещение, целостность и лимиты заголовков на каждом участке. |
| HTTP 409 или 410 | Проверьте дубликаты с разными данными, задержку нумерованных GET и закрытие потока скачивания. |
| HTTP 503 | Проверьте число сессий, `backpressure`, `overload` и доступную память. |
| `unknownUser` | Убедитесь, что панель добавила пользователя в нужный inbound. |
| Предупреждение о plaintext | Убедитесь, что порт 8443 доступен только прокси. Явный `0.0.0.0` без фильтра разрешает HTTP со всех доступных интерфейсов. |
| Предупреждение о RoutingService | Пользователи и статистика остаются доступны. Для изменения правил обновите конфигурацию ноды. |

Для сбора подробностей временно задайте `ORIGIN_CDN_DIAGNOSTICS=1`. При сравнении маршрутов сохраняйте одинаковыми TLS, Host, SNI и профиль клиента. Не публикуйте UUID, ключи панели, URL сеансов, cookie и заголовки с данными.

<a id="tests"></a>
## Тесты

[История проверок и сборок](https://github.com/sansepro/xray-rust-cdn/actions/workflows/release.yml) · [Тесты бинарника](tests/test_server.py) · [Совместимость с Go](tests/interop.py)

| Проверка | Что покрывает | Когда запускается |
| --- | --- | --- |
| Форматирование и Clippy | Стиль Rust и предупреждения компилятора | Каждый релиз |
| Модульные тесты | Декодирование, очереди, порядок пакетов, освобождение памяти, лимиты, статистика, DNS и маршруты | Каждый релиз |
| Интеграционные тесты | Запуск собранного `xray`, gRPC, повторные GET, конфликт данных, header и cookie, завершение по SIGTERM | Каждый релиз |
| Проверка артефакта | Формат ELF, архитектура, статическая линковка, версия тега, SHA-256 | Каждый релиз |
| Go Xray-core | Передача в обе стороны через SOCKS, TLS, HTTP/2 и оба размещения данных | Локально с внешним Go-клиентом |

Проверки на loopback не требуют доступа к рабочей ноде или CDN. Запускайте команды из корня проекта после [сборки](#build).

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -m unittest discover -s tests -v
```

Дополнительный тест с Go Xray-core проверялся с версией 26.11.9. Нужен OpenSSL. Укажите абсолютный путь к клиентскому бинарнику.

```bash
GO_XRAY=/path/to/go-xray python3 tests/interop.py -v
```

<a id="build"></a>
## Сборка из исходников

Linux x86-64 с установленным `rustup`. На Ubuntu выполните команды ниже. Код protobuf генерируется при сборке.

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake musl-tools file python3 openssl
rustup toolchain install 1.100.1 --profile minimal --component clippy,rustfmt --target x86_64-unknown-linux-musl
rustup override set 1.100.1
bash scripts/build.sh
./dist/xray version
(cd dist && sha256sum -c SHA256SUMS)
```

Для проверки полного серверного конфига выполните `./dist/xray run -test -config config.json`. Файл `deploy/inbound.json` содержит один объект для массива `inbounds`.

<a id="release"></a>
## Публикация релиза

[GitHub Actions](.github/workflows/release.yml) собирает ядро при отправке нового тега вида `v1.2.3` или `1.2.3`. Например, после публикации исходников с файлом workflow отправьте один тег на проверенный коммит.

```bash
git tag -a v1.0.0 -m "Xray Rust CDN v1.0.0"
git push origin refs/tags/v1.0.0
```

Версия в `xray version` берётся из тега без префикса `v`. Для локальной сборки без тега используется версия из Cargo.toml. Обычный push ветки, pull request, перенос или удаление тега и ручное создание Release для существующего тега сборку не запускают.

После успешных проверок отдельное задание с правом `contents: write` проверяет коммит тега, создаёт GitHub Release, добавляет инструкции и автоматически сформированный список изменений, прикрепляет `xray` и `SHA256SUMS`. Убедитесь, что в репозитории разрешены Actions и выдача права на публикацию. Ограничьте создание версионных тегов доверенными участниками.

## Лицензия

[MPL-2.0](LICENSE) · [Компоненты и лицензии](THIRD_PARTY_NOTICES.txt) · [Источники геоданных](data/SOURCES.md)

Независимый проект. Протоколы и protobuf-описания основаны на [XTLS/Xray-core](https://github.com/XTLS/Xray-core).
