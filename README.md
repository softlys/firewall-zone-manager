# Firewall Zone Manager

Учебный проект по построению firewall-политики на основе зон
(`external` / `internal`) с принципом **default-deny**: всё, что явно не
разрешено — запрещено.

Соответствует трём шагам базовой настройки firewall:

1. **Зоны** — внешняя и внутренняя сеть описаны как CIDR-подсети в
   `config/rules.yaml`. Всё лишнее закрыто по умолчанию (`default_action: DROP`).
2. **Правила** — whitelist конкретных портов/протоколов между зонами
   (например, `external -> internal:443/tcp`).
3. **Проверка** — симулятор прогоняет тестовый трафик через правила и
   пишет решения (`ACCEPT`/`DROP`) в лог, чтобы убедиться, что правила
   действительно сработали так, как задумано.

## Почему симулятор, а не реальный `iptables`

Скрипт **не требует root и не трогает сеть** — он моделирует прохождение
пакетов через правила в памяти. Это безопасно запускать где угодно
(CI, ноутбук, демонстрация на собеседовании) и легко тестировать.
При этом менеджер умеет **сгенерировать реальный iptables-скрипт**
(`generated_rules.sh`), который можно осознанно применить на боевом
Linux-хосте после ревью.

## Структура проекта

```
firewall-zone-manager/
├── config/
│   └── rules.yaml           # Описание зон и правил
├── src/
│   └── firewall_manager.py  # Модель зон/правил, симулятор, генератор iptables
├── tests/
│   └── test_firewall_manager.py
├── requirements.txt
└── README.md
```

## Установка

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

## Запуск демонстрации

```bash
cd src
python firewall_manager.py --config ../config/rules.yaml --demo
```

Вывод покажет решение по каждому тестовому пакету и создаст:

* `firewall_decisions.log` — полный журнал решений;
* `generated_rules.sh` — эквивалентные команды `iptables` для боевого сервера.

## Пример вывода

```
INFO ACCEPT | external(203.0.113.10) -> internal(10.0.0.5) port=443/tcp | rule='allow-external-https' | ...
WARNING DROP   | external(203.0.113.10) -> internal(10.0.0.5) port=22/tcp | rule=<default policy> | ...
```

## Запуск тестов

```bash
python -m pytest tests/ -v
```

## Как расширить

* Добавить DMZ-зону и правила `external -> dmz` отдельно от `internal`.
* Добавить rate-limiting / anti-DDoS правила.
* Подключить реальный источник трафика (например, парсинг `tcpdump`/pcap)
  вместо синтетических пакетов — для более реалистичной проверки.
