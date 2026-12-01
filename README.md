# KedrTM для OpenWrt

KedrTM управляет маршрутизацией, DNS и журналом соединений через LuCI.

## Структура репозитория

| Каталог | Что в нём |
| --- | --- |
| [router-manager/luci](router-manager/luci/) | Интерфейс LuCI. `shell` содержит вкладки и общие действия, `proxies` — карточки и редакторы прокси, `rules` — правила и распределение, `dns` — настройки DNS, `icons` — иконки, `styles` — стили по разделам. |
| [router-manager/native/rust](router-manager/native/rust/) | Cargo workspace. `kedrtm/src` содержит контроллер, обработку трафика, политику и журнал. Реализации прокси и профилей лежат в `kedrtm/src/transport`. `openwrt` содержит конфигурацию, службы, hotplug и RPC, `vendor` — закреплённые версии и патчи, `qa` — стендовые проверки. |
| [router-manager/assets/catalogs](router-manager/assets/catalogs/) | Офлайн-каталоги, локальные списки и данные редактора. |
| [router-manager/scripts](router-manager/scripts/) | Генераторы ресурсов LuCI и данных каталогов, упаковка, проверка и подпись APK в `apk`. |
| [router-manager/package](router-manager/package/) | Сборщик Rust в `rust-build`, закреплённые загрузки в `inputs`, запуск OpenWrt в `lab` и браузерные проверки в `qa/browser`. |
| [router-panel](router-panel/README.md) | Источники интерфейса журнала в `web`, адаптер LuCI в `luci/adapter`, генератор в `scripts` и установка в `deploy` и `openwrt`. |
| [modules](modules/) | Документация и сборочные материалы модулей Telegram WS и Zapret. |

Правки LuCI вносятся в исходники. Каталоги `luci/generated` содержат ресурсы для упаковки. APK и отчёты сохраняются в `router-manager/build/`, а результаты проверок Router Panel — в `router-panel/build/`. Пакет сохраняет имена ресурсов LuCI и системные пути на OpenWrt.

[GitHub Actions](.github/workflows/build.yml) собирает основной APK, семь модулей
и отдельный Router Panel для OpenWrt ARM64. Пакеты и контрольные суммы доступны
в [GitHub Releases](https://github.com/TavernMaster/KedrTM/releases).
После установки пакета с поддержкой обновлений LuCI проверяет новые выпуски
и показывает **Обновить** в заголовке KedrTM.
[Руководство по сборке](router-manager/package/README.md)
