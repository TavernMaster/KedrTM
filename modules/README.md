# Модули KedrTM

[Каталог APK](catalog.json) задаёт имена пакетов и их зависимости.

- [AmneziaWG](amneziawg/)
- [Дополнительные прокси-протоколы](compat/)
- [Журнал](journal/)
- [Telegram WS](telegram-proxy/)
- [VPN-сервер](vpn/)
- [WARP](warp/)
- [xray-rust](xray-rust/)
- [Zapret](zapret-discord/)

[Закреплённые пакеты WARP и Zapret](sources.lock.json) проверяются по SHA-256.
Общий контроллер, который запускает модули и применяет маршрутизацию, находится
в `router-manager/native/rust`.
