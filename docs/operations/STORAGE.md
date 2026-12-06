# Архивация и восстановление стендов

Инструмент [kedrtm-archive-lab](../../router-manager/native/rust/archive-lab/) упаковывает
стендовые каталоги OpenWrt. Запуск по умолчанию проверяет доступные каталоги
и оценивает объём. Для записи архива используется `--apply`. Инструмент
проверяет ссылки из конфигурации, учитывает лимиты размера и резерв места.

`kedrtm-archive-lab --restore <archive>` читает gzip и xz, сверяет пути,
байты и метаданные во временном каталоге и восстанавливает данные под `/root`.
Права доступа, владельцы, время изменения и ссылки сохраняются. При занятом
пути назначения восстановление завершается ошибкой.

Для сборки статического ARM64-бинарника запустите команду из каталога
`router-manager/native/rust` в Linux с установленными целью Rust
`aarch64-unknown-linux-gnu` и кросс-компилятором `aarch64-linux-gnu-gcc`.

```bash
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C target-feature=+crt-static' \
cargo rustc --locked --release --target aarch64-unknown-linux-gnu \
    -p kedrtm-archive-lab -- -C relocation-model=static
```
