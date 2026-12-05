"""Captura de tráfego em tempo real (opcional).

Requer privilégios de administrador (root / Administrador) e, no Windows, o Npcap.
"""
from __future__ import annotations

import socket
import sys
import tempfile
from pathlib import Path

from scapy.all import conf, sniff, wrpcap

if sys.platform.startswith("linux"):
    from scapy.arch.linux import L2ListenSocket, get_last_packet_timestamp
    from scapy.data import MTU

    class LoopbackListenSocket(L2ListenSocket):
        """Socket de captura que ignora a cópia de saída dos pacotes (``PACKET_OUTGOING``).

        No Linux, cada pacote enviado pela loopback passa duas vezes pelo socket de captura: ao sair e
        ao entrar na interface. O ``L2ListenSocket`` do Scapy guarda as duas cópias, e cada pacote
        apareceria duplicado. O libpcap (tcpdump, Wireshark) descarta a cópia de saída na loopback;
        aqui é feito o mesmo.
        """

        def recv_raw(self, x=MTU):
            pkt, sa_ll, ts = self._recv_raw(self.ins, x)
            if sa_ll[2] == socket.PACKET_OUTGOING:
                return None, None, None
            if ts is None:
                ts = get_last_packet_timestamp(self.ins)
            return self.LL, pkt, ts
else:
    LoopbackListenSocket = None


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
    kw = {}
    if LoopbackListenSocket is not None and (iface or default_interface()) == conf.loopback_name:
        kw["L2socket"] = LoopbackListenSocket
    return list(sniff(iface=iface or None, count=count, timeout=timeout, filter=bpf, store=True, **kw))


def to_pcap_bytes(packets) -> bytes:
    """Conteúdo de um arquivo PCAP com os pacotes (para download)."""
    with tempfile.TemporaryDirectory() as d:  # arquivo fechado antes de reabrir: funciona no Windows
        path = Path(d) / "captura.pcap"
        save(packets, str(path))
        return path.read_bytes()


def save(packets, path: str) -> None:
    wrpcap(path, packets)
