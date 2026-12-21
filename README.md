# Xray Rust CDN

Серверное ядро для **VLESS + XHTTP** в режиме `packet-up`. Работает с клиентами на базе Xray-core и подходит для CDN, которые разрешают только GET. Данные передаются в заголовках или cookie.

**[Скачать для Linux x86-64](https://github.com/sansepro/xray-rust-cdn/releases/latest)** · [Установка](#remnanode) · [Подключение](#xhttp) · [Настройки](#environment)

<a id="remnanode"></a>
## Установка в Remnanode

Если Remnanode уже работает в Docker, выполняйте команды из каталога с вашим `compose.yaml`. Для новой установки используйте [пример Docker Compose](deploy/compose.yaml) и заполните `.env` по [образцу](deploy/.env.example).

**1. Скачайте и проверьте ядро.** Команды подходят и для обновления.

```bash
(
  set -eu
  base=https://github.com/sansepro/xray-rust-cdn/releases/latest/download
  mkdir -p ./xray
  tmp=$(mktemp -d ./xray/.install.XXXXXX)
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL "$base/xray" -o "$tmp/xray"
  curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
  (cd "$tmp" && sha256sum -c SHA256SUMS)
  chmod 755 "$tmp/xray"
  mv -T "$tmp/xray" ./xray/xray
)
```

**2. Подключите бинарник.** В `compose.yaml` добавьте строку в существующий список `volumes` сервиса `remnanode`.

```yaml
volumes:
  - "./xray/xray:/usr/local/bin/xray:ro"
```

<a id="xhttp"></a>
## Подключение

В примере клиент подключается по HTTPS на порт `443`. Nginx завершает TLS и передаёт запросы по HTTP на `remnanode:8443` внутри сети Docker. Публиковать порт `8443` на хосте не нужно.

| Где настроить | Что сделать |
| --- | --- |
| [Профиль Remnawave](deploy/inbound.json) | Добавьте объект в массив `inbounds`. Оставьте `clients` пустым, если пользователей добавляет панель. |
| [Nginx](deploy/nginx.conf) | Замените `cdn.example.com` своим доменом. Для примера Compose положите сертификат и ключ в `ssl/fullchain.pem` и `ssl/privkey.key`. |
| CDN, если используется | Для `/xhttp` отключите кэширование. Передавайте параметры запроса, заголовки и cookie без изменений. Все запросы одной сессии направляйте на одну ноду. |
| [Клиент Xray-core](deploy/client.json) | Замените домен в `address`, `host` и `serverName`. В `users[].id` укажите UUID пользователя из панели. |

По умолчанию используется `uplinkDataPlacement: "header"`. Для передачи через cookie установите `"cookie"` на клиенте и сервере. Путь `/xhttp` должен совпадать на всех участках.

**Запустите сервисы и проверьте версию.** Для примера с Nginx выполните следующие команды.

```bash
docker compose config -q
docker compose up -d --force-recreate remnanode nginx
docker compose exec -T remnanode /usr/local/bin/xray version
```

Если Nginx работает отдельно, уберите `nginx` из команды запуска. Для проверки подключения откройте сайт через клиент и посмотрите логи ноды командой `docker compose logs --tail=50 remnanode`.

<a id="environment"></a>
## Переменные окружения

Все настройки ядра необязательны. Укажите их в `environment` сервиса `remnanode`. В готовом примере Compose оба лимита можно задать в `.env`.

| Переменная | По умолчанию | Назначение |
| --- | --- | --- |
| `SPEED_USER` | `0` | Лимит в Мбит/с на все соединения одного UUID. |
| `SPEED_CHANNEL` | `0` | Общий лимит в Мбит/с на всех пользователей ядра. |
| `ORIGIN_CDN_DIAGNOSTICS` | `0` | `0` — выключено, `1` — сводка каждые 5 секунд, `2` — подробная сводка каждую секунду. |
| `ORIGIN_CDN_SESSION_SCOPE` | `peer` | Привязка сессии за доверенным локальным прокси по IP прокси (`peer`) или клиента (`client`). |
| `ORIGIN_CDN_PROXIES` | Нет | Доверенные сети в формате CIDR для обработки `X-Forwarded-For`. |
| `ORIGIN_CDN_HTTP_FROM` | Нет фильтра | Разрешённые IP или сети CIDR для входящего HTTP без TLS, через запятую. |

**Пример лимитов.** При `SPEED_USER=25` и `SPEED_CHANNEL=500` каждый пользователь может одновременно отправлять и получать до 25 Мбит/с. Общий предел составляет 500 Мбит/с в каждую сторону. Ноль отключает соответствующий лимит.

---

[Лицензия MPL-2.0](LICENSE) · [Сторонние компоненты](THIRD_PARTY_NOTICES.txt) · [Источники геоданных](data/SOURCES.md)