# Проверка APK и откат KedrTM на Rust

В компактной карточке прокси внутри правила есть переключатель.
LuCI сохраняет состояние переключателя вместе с настройками правила.
Порядок первоначальной установки описан в [руководстве по модулям](RUST-MODULES.md).
Лимит открытых файлов и сокетов задаётся в разделе «Настройки → Ядро».
По умолчанию используется 8192, допустимый диапазон 8192–65536.
При сохранении лимит применяется к действующему ядру и записывается в
`/etc/kedrtm/core-settings.json`. Каждый новый процесс ядра получает это
значение перед запуском, в том числе после перезагрузки роутера.
Текущий APK и модули скачиваются из [GitHub Actions](README.md). Подберите
артефакт по архитектуре, проверьте `SHA256SUMS` и используйте отдельный
гостевой диск для проверки установки и отката.

## Подготовка сборки в WSL

Для дополнительных стендовых бинарников используйте Linux с Docker и образ
из шага **Build the pinned ARM64 toolchain** в [workflow](../../.github/workflows/build.yml).
Из корня репозитория подготовьте рабочий каталог стенда.

```bash
repo="$PWD/router-manager"
work=$(mktemp -d)
builder=kedrtm-ci:rust-1.96.1
target=aarch64-unknown-linux-gnu
mkdir -p "$work/cargo"

cargo_for() {
    local network=$1 source=$2 output=$3
    shift 3
    mkdir -p "$output"
    docker run --rm --network "$network" --user "$(id -u):$(id -g)" \
        -v "$source:/src:ro" -v "$work/cargo:/cargo" -v "$output:/target" \
        -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
        -e CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
        -e CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C target-feature=+crt-static' \
        -w /src "$builder" cargo +1.96.1 "$@"
}
cargo_for bridge "$repo/native/rust" "$work/target-kedr" fetch --locked --target "$target"
```

### Проверка бинарников APK в госте ARM64

Собери `kedrtm-apk-smoke` тем же ARM64-компилятором через `cargo_for`.
Проверь, что `upstream-contract`, собранный из
[upstream_contract.rs](../native/rust/qa/upstream_contract.rs), тоже
предназначен для ARM64. Перенеси оба бинарника в гостя. Каталог
`/tmp/kedrtm-proof/root` должен содержать распакованный основной пакет
и модули, перечисленные в `usr/share/kedrtm/sources/rust-build.json`.

```bash
cargo_for none "$repo/native/rust" "$work/target-kedr" rustc --locked --offline \
    --release --target "$target" -p kedrtm-rust --bin kedrtm-apk-smoke -- -C relocation-model=static
```

В гостевом OpenWrt запусти проверку в отдельном сетевом пространстве.
Проверка сверяет длины и SHA-256 бинарников, список методов LuCI и
ответы на локальный трафик TCP и UDP через `xray-rust` и TCP через
SOCKS5 `kedrtm-compat`. Результат выводится в JSON.

```sh
cd /tmp/kedrtm-proof
ip netns add kedrtm-apk-proof
trap 'ip netns delete kedrtm-apk-proof' EXIT
ip -n kedrtm-apk-proof link set lo up
ip netns exec kedrtm-apk-proof "$PWD/kedrtm-apk-smoke" "$PWD/root" "$PWD/upstream-contract"
```

### Проверка журнала на OpenWrt ARM64

Собери `kedrtm-journal-openwrt` тем же компилятором и перенеси его в гостя
вместе с проверяемым `kedrtm-rust`. Используй два изолированных сетевых
пространства с veth. Сценарий проверяет через RPC записи DNS по UDP и TCP,
принадлежность TCP-соединения к LAN по conntrack и RST закрытого порта.

```bash
cargo_for none "$repo/native/rust" "$work/target-kedr" rustc --locked --offline \
    --release --target "$target" -p kedrtm-rust --bin kedrtm-journal-openwrt -- -C relocation-model=static
```

```sh
cd /tmp/kedrtm-proof
set -e
router="journal-router-$$"
client="journal-client-$$"
ip netns add "$router"
trap 'ip netns del "$client" 2>/dev/null || :; ip netns del "$router"' EXIT
ip netns add "$client"
ip -n "$router" link add j_router type veth peer name j_client netns "$client"
ip -n "$router" link set lo up
ip -n "$client" link set lo up
ip -n "$router" addr add 10.77.0.1/24 dev j_router
ip -n "$client" addr add 10.77.0.2/24 dev j_client
ip -n "$router" link set j_router up
ip -n "$client" link set j_client up
ip netns exec "$router" sysctl -w net.netfilter.nf_conntrack_acct=1
ip netns exec "$router" nft -f - <<'NFT'
table inet journal_fixture {
    chain input {
        type filter hook input priority 0; policy accept;
        ct state { new, established } counter accept
    }
}
NFT
ip netns exec "$router" "$PWD/kedrtm-journal-openwrt" "$PWD/kedrtm-rust" "$client" j_router
```

### Кандидат модуля Telegram WS на Rust

Кандидат `0.4.1-r9` использует ARM64-бинарник `kedrtm-telegram`. Исходники
и Cargo.lock закреплены в [telegram-upstream.lock.json](../../modules/telegram-proxy/telegram-upstream.lock.json).
Патч добавляет входящие HTTP-запросы Telegram `/api` и `/apiw`, статус для KedrTM
и скрывает секрет служебного MTProto-слушателя. Исходящие подключения идут
через тот же локальный HTTP CONNECT, который KedrTM привязывает к выбранному
интерфейсу. [Upstream v2.7.2](https://github.com/valnesfjord/tg-ws-proxy-rs/tree/v2.7.2)

Модуль входит в артефакт GitHub Actions в каталоге `modules/`. Проверка
`kedrtm-build check --stage` сверяет состав и контрольные суммы.

## Локальный стенд и восстановление

Используй одноразовый гостевой OpenWrt 25.12.6 с отдельным диском QEMU.
Изоляция проверенного стенда включает `--network none`, отсутствие
опубликованных портов, SLIRP `restrict=on` и SSH внутри контейнера через
его loopback с отдельным ключом. Установи зависимости из локального
набора APK. Поставь кандидат из локального файла через `apk --no-network`.

Собери [kedrtm-openwrt-qa](../native/rust/qa/openwrt.rs) для ARM64.
Для проверки первого запуска в браузере положи бинарник в
`/tmp/kedrtm-fresh-qa/kedrtm-openwrt-qa`. Команда `seed` на стенде
с меткой `/root/kedrtm-rust-fresh-guest` записывает тестовую сеть для
точного APK `0.4.0-r1`. В пространстве `kf_origin` запусти `resolver`
и `origin` отдельно. Первый отвечает на DNS по TCP и UDP на
`198.51.100.2:17753`, второй возвращает IP источника и данные по TCP
и UDP с `198.51.100.2:17754`. Команда `client` из `kf_client` проверяет
ответы LAN DNS и исходный IP обоих соединений.

```bash
cargo_for none "$repo/native/rust" "$work/target-kedr" rustc --locked --offline \
    --release --target "$target" -p kedrtm-rust --bin kedrtm-openwrt-qa -- -C relocation-model=static
```

На чистом стенде открой LuCI, запусти первое включение, проверь DNS по TCP
и UDP с LAN-клиента и нажми **Интернет работает**.

На стенде с меткой `/root/kedrtm-rust-ui-guest` команды `luci seed` и
`luci listen` готовят тестовые прокси и каталоги, запускают DNS на
`127.0.0.1:17095` и журнал. Пути к PID находятся в
`/root/kedrtm-rust-ui-fixture`.

Для проверки отката подготовь копию гостевого диска с активной версией,
исходный APK r103 с проверкой SHA-256, снимок политики, каталогов,
профилей и настроек dnsmasq. Снимок диска делай после `sync` с паузой
контейнера и сверкой копии перед запуском. Используй те же виртуальные
LAN и DNS, чтобы сравнить маршрутизацию до и после.

Сценарий [rollback](../native/rust/qa/openwrt/rollback.rs)
проверяет точный APK r103, сохраняет отметку операции в `/etc/kedrtm`,
останавливает принадлежащие Rust службы и устанавливает прежнюю версию
из локального файла. После запуска r103 он проверяет файлы, стороннюю
таблицу nftables и четыре контрольных LAN-запроса. Для проверки
прерывания сценарий `interrupt` останавливается после записи состояния
`quiesced`. Перезагрузи только одноразового гостя и запусти `restore`
с тем же архивом. Сценарий использует метку гостя и контрольные файлы
в `/root/kedrtm-qa-recovery`. На проверенном стенде в этом каталоге были
`r103.apk`, `files.before.json` с хешами исходных файлов,
`firewall.before.txt` с выводом `nft list table inet ktfixture`,
`flows.before.json` с ответами LAN-проб и бинарник `kedrtm-openwrt-qa`.
Для стендового сценария обновления и удаления модулей используй тот же
путь к бинарнику.

```sh
cd /root/kedrtm-qa-recovery
./kedrtm-openwrt-qa rollback restore
```

Для отдельного прогона с перезагрузкой вызови
`./kedrtm-openwrt-qa rollback interrupt`. Ожидаемый код
завершения — `86`. Сохрани диск гостя, перезагрузи гостя и вызови
`restore`. Оба прогона завершаются включённым r103.

Команда `./kedrtm-openwrt-qa measure measure` для r103 и `0.4.0-r1`
делает три замера RSS, PSS и CPU и три цикла выключения и включения.
Интервалы со сменой набора процессов измеряются повторно. Время до
первого подтверждённого ответа TCP и UDP берётся с монотонных часов.
После каждого включения стенд сверяет ответы с `flows.before.json`.
Для замеров ресурсов при включённом пакете используй
`./kedrtm-openwrt-qa measure idle`.

## Проверка контроллера

Собери [kedrtm-controller-qa](../native/rust/qa/controller.rs) рядом с
`kedrtm-rust`. На Linux запусти оба сценария в контейнере без внешней сети.
`generation` проверяет байты политики, повторное применение поколения,
DNS по TCP и UDP и TLS через переданный бинарник xray-rust. `jobs`
сверяет политику и ответы DNS после восьми точек SIGKILL и ошибки
резолвера, затем проверяет повторное использование токена задания.

```sh
./kedrtm-controller-qa generation ./kedrtm-rust ./xray-rust
./kedrtm-controller-qa jobs ./kedrtm-rust ./xray-rust
```

Для ARM64 собери `kedrtm-controller-qa` тем же способом, что
`kedrtm-openwrt-qa`, с параметром `--bin kedrtm-controller-qa`. На госте
OpenWrt команда `transports` запускает и останавливает AmneziaWG и Zapret
через LuCI RPC в отдельном сетевом пространстве. С дополнительным
аргументом xray-rust она также запускает VLESS XHTTP и Telegram WS.
Для этого прогона установи соответствующие модули.

```sh
ip netns add kedrtm-transport-qa
trap 'ip netns del kedrtm-transport-qa' EXIT
ip -n kedrtm-transport-qa link set lo up
ip netns exec kedrtm-transport-qa "$PWD/kedrtm-controller-qa" transports \
    /usr/libexec/kedrtm/kedrtm-rust /usr/libexec/kedrtm/xray-rust
```

Сценарий procd использует одноразового гостя с меткой
`/root/kedrtm-package-lab-only` или `/root/kedrtm-rust-r103-guest`.
Начни со снятого захвата KedrTM. Положи `kedrtm-rust`,
`kedrtm-controller-qa` и [kedrtm-core-boot](../native/rust/init/kedrtm-core-boot)
в постоянный каталог гостя. После успешного `before` перезагрузи гостя,
запусти `after` с тем же каталогом и вызови `cleanup` для удаления
служб и временной секции UCI.

```sh
./kedrtm-controller-qa openwrt before "$PWD/kedrtm-rust" "$PWD"
# Выполни после перезагрузки одноразового гостя.
./kedrtm-controller-qa openwrt after "$PWD/kedrtm-rust" "$PWD"
./kedrtm-controller-qa openwrt cleanup "$PWD/kedrtm-rust" "$PWD"
```

## Проверка измерений Zapret

В одноразовом OpenWrt ARM64 с установленным `nfqws2` собери отдельное
сетевое пространство с loopback. Подготовь временный каталог с файлом
`isolation`, содержащим `isolated-kedrtm-benchmark-lab`, и ссылкой
`xray-rust` на установленный бинарник. В каталог сертификатов положи
`fixture.pem`, `fixture.key` и `ca.pem`. Сертификат должен содержать
имена `benchmark.fixture.example.net` и `cloudflare-dns.com` и быть
подписан этим центром.

```sh
ip netns add kedrtm-benchmark-qa
trap 'ip netns del kedrtm-benchmark-qa' EXIT
ip -n kedrtm-benchmark-qa link set lo up
ip netns exec kedrtm-benchmark-qa "$PWD/kedrtm-controller-qa" benchmark \
    /usr/libexec/kedrtm/kedrtm-rust "$PWD/bench" "$PWD/bench/certs"
```

Сценарий использует локальные HTTP, TLS и DoH. Он проверяет измерения
через две частные NFQUEUE, двухсекундный таймаут, отмену, восстановление
после SIGKILL и сохранение сторонней NFQUEUE.

## Проверка прокси

Собери [kedrtm-transport-qa](../native/rust/qa/transport.rs) вместе с
`kedrtm-rust`. Запускай сценарии в отдельных одноразовых Linux-контейнерах
без внешней сети. Для `profiles` нужен OpenSSL и эталонный Xray-core
с командой `x25519`. Для `compat` нужны OpenSSL, OpenSSH с sshd и запуск
от root для локального экземпляра sshd. Эталонные бинарники передаются явно.

```sh
cargo build --locked -p kedrtm-rust --bin kedrtm-rust --bin kedrtm-transport-qa
./kedrtm-transport-qa profiles ./kedrtm-rust ./xray-rust ./xray-oracle
./kedrtm-transport-qa compat ./kedrtm-rust ./xray-rust ./kedrtm-compat ./sing-box
./kedrtm-transport-qa supervisor ./kedrtm-rust ./xray-rust ./kedrtm-compat ./sing-box
./kedrtm-transport-qa reload ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa targets ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa active ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa selection ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa client ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa failover ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa boundaries ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa dns ./kedrtm-rust ./xray-rust ./sing-box
./kedrtm-transport-qa reverse ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa fakeip ./kedrtm-rust ./xray-rust ./sing-box
./kedrtm-transport-qa journal ./kedrtm-rust ./xray-rust
./kedrtm-transport-qa luci ./kedrtm-rust ./xray-rust
```

`profiles` проверяет VLESS XHTTP + REALITY, VMess, Trojan, Shadowsocks,
SOCKS и HTTP. `compat` проверяет дополнительные протоколы, права и
атомарную публикацию закрытых файлов, сверку ключа SSH и два обмена по
256 КиБ. `supervisor` проверяет TCP и UDP до и после SIGKILL, отказ
второго запуска, конфликт порта и сохранение чужого процесса.
`reload` проверяет замену JSON и SRS и продолжение открытых соединений.
`targets` сверяет настроенные цели и адреса, полученные из клиентского
TCP, включая их сохранение при замене соседнего каталога.
`active` проверяет ограничение параллельных проб и обработку ошибок TLS
и SOCKS. `selection` проверяет смену маршрута на реальных TCP-соединениях
и отказ KillSwitch. Для этих двух сценариев нужны OpenSSL и право
слушать локальный порт 443 в контейнере для `selection`.
`client` сверяет пассивные замеры по первому ответу и ошибкам соединения.
`failover` проверяет две TLS-пробы к резерву перед сменой маршрута,
однократную доставку клиентских данных, сохранение TCP и независимый UDP.
`boundaries` проверяет одновременную публикацию, отбрасывание позднего
замера, пределы UDP и остановку ядра во время активного обмена.
`dns` сверяет 16 локальных ответов с sing-box и проверяет DoT, DoH,
bootstrap, кэш и выбор резолвера. `reverse` проверяет CNAME, TTL и
TCP-маршрут по имени, полученному из DNS.
`journal` проверяет живые TCP и UDP, CSV, очистку сокета и обработку
ошибок API активного ядра. `luci` проверяет штатные RPC редактирования,
первое включение, управление питанием и публикацию каталога по HTTPS
без перезапуска процесса.

## Проверка FakeIP

`fakeip` запускается от root в изолированном Linux-контейнере.
Стенд сверяет обмен кэшем с sing-box, отклонение неизвестного адреса,
продолжение после SIGKILL и доступ от пользователя с UID 65534.

Для проверки перезагрузки используй одноразового гостя OpenWrt с
лабораторной меткой, собранный для ARM64 `kedrtm-transport-qa` и
точный sing-box из r103. Сохрани каталог стенда на постоянном диске
гостя и пересоздай отдельное сетевое пространство после перезагрузки.
Каждую команду запускай из этого пространства с включённым loopback.

```sh
./kedrtm-transport-qa fakeip-boot before ./kedrtm-rust ./r103-sing-box ./fixture
# Выполни после перезагрузки одноразового гостя.
./kedrtm-transport-qa fakeip-boot after ./kedrtm-rust ./r103-sing-box ./fixture
```

## Проверка публикации каталогов

Собери [kedrtm-catalog-qa](../native/rust/qa/catalog.rs) в каталоге
`native/rust`. Запусти его в Linux-контейнере без внешней сети,
передав путь к sing-box, который поддерживает SRS версий 1–4.
Для временных сертификатов нужен OpenSSL.

```sh
cargo build --locked -p kedrtm-rust --bin kedrtm-rust --bin kedrtm-catalog-qa
target/debug/kedrtm-catalog-qa target/debug/kedrtm-rust /path/to/sing-box
```

Стенд сверяет SRS, откат и восстановление публикации, правила хранения
истории, загрузку по HTTPS через CONNECT и применение обновления
планировщиком с локальным DoH.
