# Jorey

Экспериментальный прокси SOCKS5 CONNECT на Rust. Клиент принимает обычный
SOCKS5 по TCP и поток SOCKS5 поверх KCP по UDP. Оба локальных входа
слушают loopback. DNS-имена из SOCKS5 разрешает сервер.

## Сборка и локальная проверка

Нужны Rust, C-совместимый компилятор и make для встроенного LuaJIT.
Для проверки с реальными сокетами понадобятся Python 3, OpenSSL и curl.

```sh
cargo build --release --locked
cargo test --locked
python3 tools/smoke.py
```

Дымовой тест сам запускает HTTP-сервер, клиент и сервер Jorey на loopback
с временными сертификатом и ключом. Он сверяет SHA-256 скачанного файла,
печатает полезную скорость для HTTPS и WSS и проверяет SOCKS5 через UDP KCP.

## Запуск вручную

```sh
mkdir -p .local
(umask 077; target/release/jorey keygen > .local/psk)
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -days 7 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:FALSE \
  -keyout .local/key.pem -out .local/cert.pem

target/release/jorey server --cert .local/cert.pem --key .local/key.pem \
  --psk-file .local/psk
```

Во втором терминале:

```sh
target/release/jorey client --ca .local/cert.pem --psk-file .local/psk --seed luna
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

Если опустить `--seed`, клиент запросит сид на старте. По умолчанию TCP
SOCKS5 находится на `127.0.0.1:1080`, UDP KCP на `127.0.0.1:1081`, а
сервер принимает WSS на порту 4141 и HTTPS на 4142. При соединении с
другой машиной задайте клиенту `--wss`, `--https` и `--tls-name`,
включённое в SAN сертификата. KCP-вход принимает сырые сегменты
стандартного формата KCP без FEC и дополнительных UDP-обёрток. После
сборки сегментов ожидается обычное рукопожатие SOCKS5. KCP не передаёт
TCP FIN. Для приложений, которые требуют закрывать каждую половину
соединения независимо, используйте TCP SOCKS5.

## Сид, модель и профили

`jorey profiles` печатает все 30 профилей, а `jorey select some-seed`
показывает выбор для конкретного сида. Сид хешируется в 32 байта SHA‑256.
Первым двум байтам соответствует профиль из встроенного дерева
`DecisionTreeClassifier`. Дерево обучалось на 20 000 синтетических
примерах. Оно воспроизводит назначенное разбиение сидов и его точность
относится к этим меткам. Python для запуска клиента и сервера не нужен.
Воспроизвести обучение можно через `python3 tools/train.py` с
scikit-learn и NumPy.

Все 30 Lua-файлов выполняются в LuaJIT при старте. Десять профилей
используют JPEG по HTTPS, десять используют MP4, ещё десять используют
Ogg/Opus. Профили различаются HTTP-путём, типом носителя для заголовка
Accept, префиксом защищённой записи, размером блока и шагом дополнения.
В части видео- и аудиопрофилей для данных используется WSS.

## Транспорт

Для каждого SOCKS-подключения клиент устанавливает WSS и шифрует
идентификатор стратегии. Стороны используют общий 256-битный ключ и два
случайных значения сеанса для независимых ключей каждого направления.
ChaCha20-Poly1305 защищает команды и данные дополнительно к TLS. Если
выбран HTTPS, сервер возвращает одноразовый токен, и клиент открывает
двунаправленный POST с HTTP/1.1 chunked transfer на втором TLS-порту.
В WSS-режиме данные остаются на исходном соединении.

Перед каждым зашифрованным сообщением идёт целый JPEG, MP4 или Opus-файл,
в зависимости от профиля. Чередование относится к HTTP chunks или
WebSocket messages. TCP и TLS могут по-своему объединять и делить
записи. Визуальный формат HTTP-потока зависит от профиля, а его
различимость средствами анализа трафика пока не измерялась.

JPEG получен уменьшением `flower.jpg` из scikit-learn. Автор исходного
фото — [vultilion](https://www.flickr.com/photos/vultilion/6056698931/),
лицензия [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/).
Тестовое видео и звуковой сигнал синтезированы с FFmpeg.

## Сборки GitHub Actions

Workflow **Build** собирает CLI для Linux x86-64, Windows x86-64,
macOS Apple Silicon и macOS Intel. Готовые файлы доступны в разделе
Artifacts соответствующего запуска. На Linux workflow также запускает
проверку с реальными сокетами.

Для iOS 15 и новее workflow собирает `Jorey.xcframework` для устройств
ARM64 и симулятора на Apple Silicon. Для подключения к приложению
добавьте XCFramework в Xcode и импортируйте модуль `Jorey`. Функция
`jorey_client_start` принимает NUL-терминированную строку JSON с полями
`socks`, `kcp`, `wss`, `https` (адреса вида IP:порт),
`tls_name`, `seed`, `ca_pem` (PEM сертификата) и `psk` (64
шестнадцатеричные цифры). Она запускает оба локальных слушателя и возвращает
указатель либо `NULL` при ошибке. По завершении один раз передайте
полученный указатель в `jorey_client_stop`. LuaJIT на iOS исполняет
профили в режиме интерпретатора.

## Выпуск конфигов из LaLune Panel

Запустите сервер с дополнительными `--admin-listen 127.0.0.1:9081`,
`--admin-token-file .local/admin-token` и `--registry .local/clients.json`.
Запрос `POST /v1/clients` с заголовком `Authorization: Bearer …`
принимает `{"expiry": 0}` или Unix timestamp и возвращает индивидуальные
`client_id` и `psk`. Доступ к management API нужен только панели.
Лимит срока применяется при подключении и для открытых потоков.

Сохраните выданную панелью строку `jorey://…` в отдельный файл и
запустите `jorey client-config /путь/к/файлу`. Опции `--socks` и `--kcp`
задают адреса локальных входов.
