# KedrTM для OpenWrt

KedrTM управляет маршрутизацией, DNS и журналом соединений через LuCI.

- [KedrTM](router-manager/README.md) содержит контроллер, LuCI и офлайн-каталоги.
- [Router Panel](router-panel/README.md) содержит интерфейс и установщик журнала.
- [Модули](modules/) содержат материалы по Telegram WS и Zapret.

[GitHub Actions](.github/workflows/build.yml) собирает основной APK, шесть модулей
и отдельный Router Panel для OpenWrt ARM64. Скачайте нужный артефакт запуска
**Build KedrTM** и проверьте контрольные суммы.
[Руководство по сборке](router-manager/package/README.md)
