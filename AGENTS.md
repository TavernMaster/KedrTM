# Работа с KedrTM

Сохраняй рабочие маршруты и обновляй документацию после существенных изменений.
Тестируй установку, перезапуск и откат на изолированном OpenWrt. Для проверки
контрактов политики и каталогов запусти `cargo test --locked --test contracts`
из `router-manager/native/rust`.

- [Структура проекта](README.md)
- [Сборка APK и проверка артефактов](router-manager/package/README.md)
- [Изолированный стенд OpenWrt](router-manager/package/RUST-LOCAL.md)
- [Модули и проверка LuCI](router-manager/package/RUST-MODULES.md)
