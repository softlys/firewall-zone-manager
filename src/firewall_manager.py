"""
Firewall Zone Manager
======================

Учебный / портфолио-проект, демонстрирующий базовый подход к построению
firewall-политики по зонам (external / internal) с явным whitelisting портов.

Идея (по методичке):
    1. Зоны: внешняя и внутренняя, всё лишнее закрыто (default-deny).
    2. Правила: разрешаешь только нужные порты, остальное режешь.
    3. Проверка: смотришь логи и убеждаешься, что правила сработали.

Модуль умеет:
    * Загружать декларативное описание зон и правил из YAML.
    * Симулировать прохождение "пакетов" через правила (без реальной сети —
      безопасно запускать где угодно, не требует root).
    * Вести подробный лог решений (ACCEPT/DROP) — для пункта "Проверка".
    * Генерировать эквивалентные команды iptables, которые можно применить
      на реальном Linux-хосте (отдельным шагом, руками, после ревью).

Запуск демонстрации:
    python firewall_manager.py --config ../config/rules.yaml --demo
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterable

import yaml

# --------------------------------------------------------------------------- #
# Логирование — отдельный логгер для решений firewall, пишет и в консоль,
# и в файл firewall_decisions.log (пункт методички "смотришь логи").
# --------------------------------------------------------------------------- #

logger = logging.getLogger("firewall")
logger.setLevel(logging.INFO)

_console_handler = logging.StreamHandler(sys.stdout)
_console_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
logger.addHandler(_console_handler)


def enable_file_logging(path: str = "firewall_decisions.log") -> None:
    """Дополнительно пишем решения в файл, чтобы их можно было проверить постфактум."""
    file_handler = logging.FileHandler(path, mode="a", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(file_handler)


# --------------------------------------------------------------------------- #
# Модель данных
# --------------------------------------------------------------------------- #

class Action(str, Enum):
    ACCEPT = "ACCEPT"
    DROP = "DROP"


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"


@dataclass(frozen=True)
class Zone:
    """Сетевая зона: имя + список CIDR-подсетей, которые к ней относятся."""

    name: str
    networks: tuple[ipaddress.IPv4Network, ...]

    def contains(self, ip: str) -> bool:
        addr = ipaddress.IPv4Address(ip)
        return any(addr in net for net in self.networks)


@dataclass(frozen=True)
class Rule:
    """Одно правило: из какой зоны в какую, на какой порт/протокол — allow."""

    name: str
    src_zone: str
    dst_zone: str
    port: int
    protocol: Protocol
    action: Action = Action.ACCEPT

    def matches(self, src_zone: str, dst_zone: str, port: int, protocol: Protocol) -> bool:
        return (
            self.src_zone == src_zone
            and self.dst_zone == dst_zone
            and self.port == port
            and self.protocol == protocol
        )


@dataclass
class Packet:
    """Упрощённое представление сетевого пакета для симуляции."""

    src_ip: str
    dst_ip: str
    port: int
    protocol: Protocol
    description: str = ""


# --------------------------------------------------------------------------- #
# Менеджер firewall
# --------------------------------------------------------------------------- #

class FirewallManager:
    """
    Хранит зоны и упорядоченный список правил.
    Политика по умолчанию — DROP (default-deny), как и требует методичка:
    "всё лишнее закрыто".
    """

    def __init__(self, zones: Iterable[Zone], rules: Iterable[Rule], default_action: Action = Action.DROP):
        self.zones: dict[str, Zone] = {z.name: z for z in zones}
        self.rules: list[Rule] = list(rules)
        self.default_action = default_action

    # -- загрузка конфигурации ------------------------------------------- #

    @classmethod
    def from_yaml(cls, path: str | Path) -> "FirewallManager":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))

        zones = [
            Zone(
                name=z["name"],
                networks=tuple(ipaddress.IPv4Network(cidr) for cidr in z["networks"]),
            )
            for z in data["zones"]
        ]

        rules = [
            Rule(
                name=r["name"],
                src_zone=r["src_zone"],
                dst_zone=r["dst_zone"],
                port=int(r["port"]),
                protocol=Protocol(r["protocol"]),
                action=Action(r.get("action", "ACCEPT")),
            )
            for r in data["rules"]
        ]

        default_action = Action(data.get("default_action", "DROP"))
        return cls(zones=zones, rules=rules, default_action=default_action)

    # -- определение зоны по IP ------------------------------------------- #

    def resolve_zone(self, ip: str) -> str:
        """
        Возвращает имя зоны, содержащей ip. Если адрес подпадает под
        несколько зон (например, internal 10.0.0.0/24 является подмножеством
        external 0.0.0.0/0), выбирается зона с самой специфичной (самой
        длинной) подсетью — иначе широкая external всегда перекрывала бы
        более узкую internal.
        """
        best_zone: str | None = None
        best_prefixlen = -1
        for zone in self.zones.values():
            for net in zone.networks:
                if ipaddress.IPv4Address(ip) in net and net.prefixlen > best_prefixlen:
                    best_zone = zone.name
                    best_prefixlen = net.prefixlen
        return best_zone or "unknown"

    # -- ядро: проверка одного пакета -------------------------------------- #

    def evaluate(self, packet: Packet) -> Action:
        """
        Прогоняет пакет через список правил по порядку (first match wins).
        Если ни одно правило не подошло — применяется default_action (DROP).
        """
        src_zone = self.resolve_zone(packet.src_ip)
        dst_zone = self.resolve_zone(packet.dst_ip)

        for rule in self.rules:
            if rule.matches(src_zone, dst_zone, packet.port, packet.protocol):
                self._log_decision(packet, src_zone, dst_zone, rule.action, matched_rule=rule.name)
                return rule.action

        self._log_decision(packet, src_zone, dst_zone, self.default_action, matched_rule=None)
        return self.default_action

    def evaluate_many(self, packets: Iterable[Packet]) -> list[Action]:
        return [self.evaluate(p) for p in packets]

    def _log_decision(
        self,
        packet: Packet,
        src_zone: str,
        dst_zone: str,
        action: Action,
        matched_rule: str | None,
    ) -> None:
        rule_info = f"rule='{matched_rule}'" if matched_rule else "rule=<default policy>"
        message = (
            f"{action.value:6s} | {src_zone}({packet.src_ip}) -> {dst_zone}({packet.dst_ip}) "
            f"port={packet.port}/{packet.protocol.value} | {rule_info} | {packet.description}"
        )
        if action is Action.ACCEPT:
            logger.info(message)
        else:
            logger.warning(message)

    # -- экспорт в реальные iptables-команды -------------------------------- #

    def to_iptables_script(self) -> str:
        """
        Генерирует shell-скрипт с эквивалентными правилами iptables.
        Скрипт НЕ выполняется автоматически — его нужно осознанно применить
        на реальном хосте (после ревью) через `sudo bash generated_rules.sh`.
        """
        lines = [
            "#!/usr/bin/env bash",
            "# Автоматически сгенерировано firewall_manager.py — проверьте перед применением.",
            "set -euo pipefail",
            "",
            "# Default-deny policy (всё лишнее закрыто):",
            "iptables -P INPUT DROP",
            "iptables -P FORWARD DROP",
            "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            "",
            "# Явные разрешения (whitelist):",
        ]
        for rule in self.rules:
            zone = self.zones.get(rule.src_zone)
            src_desc = ",".join(str(n) for n in zone.networks) if zone else rule.src_zone
            if rule.action is Action.ACCEPT:
                lines.append(
                    f"iptables -A INPUT -p {rule.protocol.value} --dport {rule.port} "
                    f"-s {src_desc} -j ACCEPT  # {rule.name}"
                )
        lines.append("")
        lines.append("echo 'Firewall rules applied.'")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI / демонстрация
# --------------------------------------------------------------------------- #

def _build_demo_packets() -> list[Packet]:
    return [
        Packet("203.0.113.10", "10.0.0.5", 443, Protocol.TCP, "внешний клиент -> HTTPS сервер (разрешено)"),
        Packet("203.0.113.10", "10.0.0.5", 22, Protocol.TCP, "внешний клиент -> SSH сервер (должно быть запрещено)"),
        Packet("10.0.0.20", "10.0.0.5", 22, Protocol.TCP, "внутренний админ -> SSH сервер (разрешено)"),
        Packet("198.51.100.7", "10.0.0.5", 80, Protocol.TCP, "внешний клиент -> HTTP сервер (разрешено)"),
        Packet("203.0.113.99", "10.0.0.5", 3306, Protocol.TCP, "внешний клиент -> MySQL (должно быть запрещено)"),
    ]


def run_demo(config_path: str) -> None:
    enable_file_logging()
    fw = FirewallManager.from_yaml(config_path)

    logger.info("=== Запуск симуляции трафика ===")
    results = fw.evaluate_many(_build_demo_packets())

    accepted = results.count(Action.ACCEPT)
    dropped = results.count(Action.DROP)
    logger.info(f"=== Итог: ACCEPT={accepted}, DROP={dropped}. Подробности выше и в firewall_decisions.log ===")

    script_path = Path("generated_rules.sh")
    script_path.write_text(fw.to_iptables_script(), encoding="utf-8")
    logger.info(f"Эквивалентный iptables-скрипт сохранён в {script_path.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Firewall Zone Manager — симулятор firewall-политики по зонам")
    parser.add_argument("--config", default="../config/rules.yaml", help="Путь к YAML с зонами и правилами")
    parser.add_argument("--demo", action="store_true", help="Прогнать демонстрационный набор пакетов")
    args = parser.parse_args()

    if args.demo:
        run_demo(args.config)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
