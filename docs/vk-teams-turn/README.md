# TURN-креды через VK Teams (без аккаунта VK и без ссылки на звонок)

**Статус на 2026-12-05: работает, в приложении основной способ.** Живой прогон `teams_test.py`:

```
urls: ['turn:90.156.236.88:19302', 'turn:91.231.135.188:19302']
creds expire in 8.0 h
OK   90.156.236.88:19302: relay 90.156.236.88:60775
OK   91.231.135.188:19302: relay 91.231.135.188:57163
RESULT: TURN creds work
```

## Идея

Регистрируем гостя в VK Teams (VK WorkSpace), от его имени сами создаём звонок
в OK Calls и в ответе на создание получаем TURN-креды.

```
auth/guest            -> token, sn
aim/startSession      -> aimsid
okcalls/getAuthToken  -> auth_token
auth.anonymLogin      -> session_key
vchat.startConversation -> join_link + turn_server {urls, username, credential}
```

## Запуск проверки

```
python3 -I docs/vk-teams-turn/teams_test.py
```

Нужен только Python 3. За запуск: один гость, один звонок, затем TURN Allocate
по UDP на каждый адрес с немедленным освобождением. Секреты в выводе замаскированы.

## Запросы

Заголовки везде:

```
Origin: https://myteam.mail.ru
Referer: https://myteam.mail.ru/
User-Agent: обычный десктопный Chrome
```

`TEAMS = https://u.myteam.vmailru.net`, `OKCDN = https://calls.okcdn.ru/fb.do`

### 1. Гость — `POST TEAMS/api/v149/rapi/auth/guest` (JSON)

```json
{"reqId": "78200-<unix time>", "params": {"name": "Test Guest", "scopes": ["calls/probe"]}}
```

Берём `results.token` и `results.sn` (вида `...@guest`).

### 2. Сессия — `POST TEAMS/api/v149/wim/aim/startSession` (form)

| поле | значение |
|---|---|
| `ts` | unix time |
| `a` | token из шага 1 |
| `userSn` | sn из шага 1 |
| `k` | `ic1zmlWFTdkiTnkL` (после `zm` буква l, не цифра 1) |
| `view` | `online` |
| `clientName` | `webVKTeams` |
| `language` | `en-US` |
| `deviceId` | UUID, тот же, что `device_id` в шаге 4 |
| `sessionTimeout` | `2592000` |
| `assertCaps` | `094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000` |
| `events` | `myInfo,presence,webrtcMsg` |

Берём `aimsid`.

### 3. Токен звонков — `POST TEAMS/api/v149/rapi/okcalls/getAuthToken` (JSON)

Доп. заголовок `X-Teams-Aimsid: <aimsid>`.

```json
{"reqId": "10711-<unix time>", "aimsid": "<aimsid>"}
```

Берём `results.token` (дальше `auth_token`).

### 4. Анонимный вход — `POST OKCDN` (form)

`method=auth.anonymLogin`, `application_key=CIAPPDKGDIHBABABA`, `format=JSON`,
`session_data`:

```json
{"version": 3, "device_id": "<UUID>", "client_version": "1.1",
 "client_type": "SDK_JS", "auth_token": "<auth_token>"}
```

Берём `session_key`.

### 5. Звонок — `POST OKCDN` (form)

| поле | значение |
|---|---|
| `method` | `vchat.startConversation` |
| `application_key` | `CIAPPDKGDIHBABABA` |
| `format` | `JSON` |
| `session_key` | из шага 4 |
| `anonymToken` | `auth_token` из шага 3 |
| `conversationId` | новый UUID |
| `isVideo` | `false` |
| `protocolVersion` | `6` |
| `createJoinLink` | `true` |

Ответ: `join_link`, `turn_server.urls`, `turn_server.username`,
`turn_server.credential`. Срок жизни — unix time в начале `username` (до `:`).

## Что проверено, а что нет

Проверено: вся цепочка 1–5 и TURN Allocate по UDP на два сервера.

Не проверено:
- прокачка трафика через relay до нашего сервера (CreatePermission / ChannelBind, DTLS);
- TURN по TCP;
- скорость и лимиты на один набор кредов (сколько потоков/аллокаций);
- rate limit на регистрацию гостей и создание звонков;
- работа с мобильных сетей и белых списков;
- сколько реально живут креды (заявлено 8 часов).

## Откуда взяты параметры

Из чужого APK `app-release.apk_Decompiler.com.zip`
(sha256 `e43294695e9113bf24d38fc07540518fc224835f7ddd606e9facda7c074095ac`),
библиотека `resources/lib/arm64-v8a/libwdtt.so` (Go).
Главная функция: `main.(*vkTeamsFallbackClient).mintPayload`; там он называется
"autonomous fallback". Рядом `vkTeamsClassifyOKError` (разбирает `error_code`,
отдельно "rate limit") и `parseVKTeamsCredExpiry`.

`apk_dis.go.txt` — разборщик, которым это читалось (листинг вызовов и строк
по функциям из arm64 ELF). Чтобы запустить: переименовать в `main.go`, положить
в отдельную папку с `go.mod` (`module dis`) и подпапкой `arm64asm`
(копия `$(go env GOROOT)/src/cmd/vendor/golang.org/x/arch/arm64/arm64asm`),
затем `go run . libwdtt.so '<regexp имени функции>'`.
Константы в `.data.rel.ro` заполняются релокациями — смотреть `readelf -rW`.

Восстановленная раньше документация ошибалась или молчала про: `k`, `userSn`,
тело шага 3, `version` (было 2), `client_version` (было числом), `anonymToken`,
`protocolVersion`. Если сломается — сначала сверить свежий APK.

## В приложении: основной способ (2026-12-05)

- Настройки туннеля → «Способ»: **VK Teams** (по умолчанию) или «Ссылки VK».
  У тех, кто обновляется, тоже включается VK Teams, даже если был вход в аккаунт.
- 9..54 потоков; каждые 9 — свои гость и звонок (`SettingsStore.TEAMS_MAX_WORKERS`).
- Go: `-vk-auth teams -teams-cache <файл>`; `go_client/creds_teams.go`,
  `creds_teams_store.go`.
- Кэш на диске (`files/teams_creds.json`, 0600): креды берутся снова, пока до
  конца срока больше 30 мин (то есть ~7 ч из 8), и переподключения не создают
  новых гостей. Запись удаляется при ошибках авторизации, а также если за
  прошлый запуск туннеля на ней не поднялся ни один поток (пометка `Pending`
  ставится при использовании и снимается на первом READY).
- Защита: 3 попытки на сеть, минута паузы после rate limit, не больше 20
  регистраций за 10 минут.
- Ссылки на звонок не нужны для подключения, пинга, диагностики и профилей.
- Автоматического отката на «Ссылки VK» нет: переключается вручную.

### Проверено на телефоне (TECNO LH6n, Android 13, Wi-Fi, режим Raw, 36 потоков)

- Подключается; 4 набора кредов, TURN-серверы разные.
- Загрузка через туннель 1.6–2.5 Мбит/с одним TCP-потоком, RTT ~140–340 мс при
  включённом экране (до ~800 мс во сне). Сравнения с каналом без VPN и с режимом
  «Ссылки VK» нет.

### Не проверено

- Переподключение с кэшем на устройстве (есть только unit-тест).
- Мобильная сеть и белые списки; режим WG; TURN по TCP.
- Долгая работа и обновление после истечения кредов (~8 ч).
- Квота аллокаций на один набор кредов.
- Запуск: `cd go_client && TEAMS_LIVE=1 go test -run TeamsLive -v` — живая
  проверка цепочки без телефона.
