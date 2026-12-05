"""Captura de tráfego em tempo real (opcional).

Requer privilégios de administrador (root / Administrador) e, no Windows, o Npcap.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from scapy.all import conf, sniff, wrpcap


def interfaces() -> list[str]:
    """Nomes das interfaces de rede, como o ``sniff`` os aceita.

    No Windows, ``get_if_list()`` devolve identificadores como ``\\Device\\NPF_{GUID}``. Os nomes de
    ``conf.ifaces`` são os legíveis ("Ethernet", "Wi-Fi") e o Scapy os resolve da mesma forma.
    """
    try:
        return sorted(i.name for i in conf.ifaces.values())
    except Exception:  # noqa: BLE001
        return []


def default_interface() -> str | None:
    """Interface usada pelo Scapy quando nenhuma é escolhida (a da rota padrão)."""
    try:
        return getattr(conf.iface, "name", None) or str(conf.iface)
    except Exception:  # noqa: BLE001
        return None


def describe(name: str) -> str:
    """Rótulo de uma interface para exibição: nome e, se diferente, a descrição do adaptador."""
    try:
        desc = conf.ifaces.dev_from_name(name).description
    except Exception:  # noqa: BLE001
        return name
    return f"{name} ({desc})" if desc and desc != name else name


def live_capture(iface: str | None = None, count: int = 500, timeout: int = 30, bpf: str | None = None):
    """Captura pacotes da interface e retorna a lista de pacotes Scapy.

    Termina ao atingir ``count`` pacotes ou após ``timeout`` segundos, o que vier primeiro.
    Sem privilégios, o Scapy levanta ``PermissionError``.
    """
    bpf = (bpf or "").strip() or None
    return list(sniff(iface=iface or None, count=count, timeout=timeout, filter=bpf, store=True))


def to_pcap_bytes(packets) -> bytes:
    """Conteúdo de um arquivo PCAP com os pacotes (para download)."""
    with tempfile.TemporaryDirectory() as d:  # arquivo fechado antes de reabrir: funciona no Windows
        path = Path(d) / "captura.pcap"
        save(packets, str(path))
        return path.read_bytes()


def save(packets, path: str) -> None:
    wrpcap(path, packets)
