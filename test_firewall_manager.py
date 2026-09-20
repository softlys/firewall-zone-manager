"""
Тесты для firewall_manager.py.

Запуск:
    cd firewall-zone-manager
    python -m pytest tests/ -v
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from firewall_manager import Action, FirewallManager, Packet, Protocol, Zone  # noqa: E402


def make_manager() -> FirewallManager:
    config_path = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"
    return FirewallManager.from_yaml(config_path)


def test_external_https_is_accepted():
    fw = make_manager()
    packet = Packet("203.0.113.10", "10.0.0.5", 443, Protocol.TCP)
    assert fw.evaluate(packet) is Action.ACCEPT


def test_external_ssh_is_dropped_by_default_policy():
    fw = make_manager()
    packet = Packet("203.0.113.10", "10.0.0.5", 22, Protocol.TCP)
    assert fw.evaluate(packet) is Action.DROP


def test_internal_ssh_is_accepted():
    fw = make_manager()
    packet = Packet("10.0.0.20", "10.0.0.5", 22, Protocol.TCP)
    assert fw.evaluate(packet) is Action.ACCEPT


def test_unlisted_port_is_dropped():
    fw = make_manager()
    packet = Packet("203.0.113.99", "10.0.0.5", 3306, Protocol.TCP)
    assert fw.evaluate(packet) is Action.DROP


def test_zone_resolution():
    zone = Zone(name="internal", networks=(__import__("ipaddress").IPv4Network("10.0.0.0/24"),))
    assert zone.contains("10.0.0.5") is True
    assert zone.contains("8.8.8.8") is False


def test_iptables_script_contains_default_deny():
    fw = make_manager()
    script = fw.to_iptables_script()
    assert "iptables -P INPUT DROP" in script
    assert "--dport 443" in script
