# Модули KedrTM

[Каталог компонентов](catalog.json) задаёт пакеты и их зависимости.

- [AmneziaWG](amneziawg/)
- [Дополнительные прокси-протоколы](compat/)
- [Журнал](journal/) входит в основной пакет
- [Telegram WS](telegram-proxy/)
- [XRay-Server](vpn/)
- [WARP](warp/)
- [XRay-Client](xray-rust/)
- [Zapret](zapret-discord/)

[Закреплённые пакеты WARP и Zapret](sources.lock.json) проверяются по SHA-256.
Общий контроллер, который запускает модули и применяет маршрутизацию, находится
в `router-manager/native/rust`.
