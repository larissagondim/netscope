"""Captura de tráfego em tempo real (opcional).

Requer privilégios de administrador (root / Administrador) e, no Windows, o Npcap.
"""
from __future__ import annotations

import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

from scapy.all import conf, sniff, wrpcap
from scapy.interfaces import resolve_iface

from netscope.parser import Capture, extract_safe, to_dataframe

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

SOL_PACKET, PACKET_STATISTICS = 263, 6  # <linux/if_packet.h>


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


class LiveSession:
    """Captura contínua em segundo plano, para acompanhar o tráfego enquanto ele chega.

    Uma thread só lê o socket de captura e guarda os pacotes: interpretar cada pacote ali deixaria a
    leitura lenta, e em rajadas o kernel descartaria pacotes com o buffer do socket cheio. A interface
    pede ``snapshot()`` periodicamente; ele interpreta só os pacotes novos e devolve um ``Capture`` com
    tudo o que chegou até ali. ``dropped`` conta os pacotes que o kernel descartou mesmo assim (Linux).

    A captura termina com ``stop()``, ao atingir ``max_packets`` ou após ``max_seconds``. O limite de
    tempo é uma proteção: se a página for fechada sem parar a captura, ela não continua para sempre
    (rodando como root).

    ``source`` substitui o socket de captura por qualquer objeto com ``recv()`` e ``select()``, como
    um ``PcapReader`` (usado nos testes).
    """

    POLL_S = 0.2  # intervalo máximo entre verificações do pedido de parada
    RCVBUF = 8 * 1024 * 1024  # buffer de recepção do socket (o Scapy usa 64 KB)

    def __init__(self, iface: str | None = None, bpf: str | None = None, max_packets: int = 50_000,
                 max_seconds: float = 600, source=None):
        self.iface = iface or None
        self.bpf = (bpf or "").strip() or None
        self.max_packets = max_packets
        self.max_seconds = max_seconds
        self.source = source
        self.error: Exception | None = None
        self.stop_reason: str | None = None
        self.started_at: float | None = None
        self.dropped = 0
        self._packets: list = []
        self._records: list[dict] = []
        self._raw: list[bytes] = []
        self._link_cls: list[str] = []
        self._lock = threading.Lock()        # protege _packets (thread de captura × interface)
        self._parse_lock = threading.Lock()  # protege _records/_raw/_link_cls e o snapshot
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock = None
        self._snap: Capture | None = None

    # ---- ciclo de vida ----
    def start(self) -> "LiveSession":
        """Abre o socket e inicia a thread. Sem privilégios, levanta ``PermissionError`` aqui mesmo."""
        self._sock = self.source if self.source is not None else self._open()
        self._enlarge_buffer()
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._run, name="netscope-live", daemon=True)
        self._thread.start()
        return self

    def _open(self):
        name = self.iface or default_interface()
        if LoopbackListenSocket is not None and name == conf.loopback_name:
            return LoopbackListenSocket(iface=name, filter=self.bpf)
        return resolve_iface(self.iface or conf.iface).l2listen()(iface=self.iface or conf.iface, filter=self.bpf)

    def _enlarge_buffer(self) -> None:
        ins = getattr(self._sock, "ins", None)
        if not isinstance(ins, socket.socket):
            return
        for opt in (getattr(socket, "SO_RCVBUFFORCE", None), socket.SO_RCVBUF):  # FORCE: acima do limite, se root
            if opt is None:
                continue
            try:
                ins.setsockopt(socket.SOL_SOCKET, opt, self.RCVBUF)
                return
            except OSError:
                continue

    def _update_drops(self) -> None:
        """Soma os descartes do kernel (PACKET_STATISTICS zera o contador a cada leitura). Só Linux."""
        ins = getattr(self._sock, "ins", None)
        if not sys.platform.startswith("linux") or not isinstance(ins, socket.socket):
            return
        try:
            _, drops = struct.unpack("II", ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            self.dropped += drops
        except OSError:
            pass

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self) -> None:
        deadline = time.monotonic() + self.max_seconds
        try:
            next_stats = 0.0
            while not self._stop.is_set():
                if time.monotonic() >= next_stats:
                    self._update_drops()
                    next_stats = time.monotonic() + 1
                if time.monotonic() >= deadline:
                    self.stop_reason = "tempo máximo atingido"
                    break
                for s in self._sock.select([self._sock], self.POLL_S):
                    try:
                        pkt = s.recv()
                    except EOFError:  # fonte finita (arquivo)
                        self.stop_reason = "fim da fonte"
                        self._stop.set()
                        break
                    if pkt is None:  # descartado pelo socket (ex.: cópia de saída na loopback)
                        continue
                    if self._add(pkt) >= self.max_packets:
                        self.stop_reason = "limite de pacotes atingido"
                        self._stop.set()
                        break
            else:
                self.stop_reason = self.stop_reason or "parada pelo usuário"
        except Exception as exc:  # noqa: BLE001  (ex.: interface desconectada)
            self.error = exc
            self.stop_reason = "erro na captura"
        finally:
            self._update_drops()
            try:
                self._sock.close()
            except Exception:  # noqa: BLE001
                pass

    def _add(self, pkt) -> int:
        with self._lock:
            self._packets.append(pkt)
            return len(self._packets)

    # ---- leitura ----
    def __len__(self) -> int:
        return len(self._packets)

    @property
    def elapsed(self) -> float:
        return time.time() - self.started_at if self.started_at else 0.0

    def snapshot(self) -> Capture:
        """Tudo o que foi capturado até agora. Interpreta só os pacotes novos desde a última chamada;
        sem pacotes novos, devolve o mesmo objeto."""
        with self._parse_lock:
            with self._lock:
                new = self._packets[len(self._records):]
            if self._snap is not None and not new:
                return self._snap
            for pkt in new:
                self._records.append(extract_safe(pkt, len(self._records) + 1))
                self._raw.append(bytes(pkt))
                self._link_cls.append(type(pkt).__name__)
            self._snap = Capture(df=to_dataframe(self._records), raw=list(self._raw), link_cls=list(self._link_cls))
            return self._snap

    def to_pcap_bytes(self) -> bytes:
        with self._lock:
            packets = list(self._packets)
        return to_pcap_bytes(packets)


def to_pcap_bytes(packets) -> bytes:
    """Conteúdo de um arquivo PCAP com os pacotes (para download)."""
    with tempfile.TemporaryDirectory() as d:  # arquivo fechado antes de reabrir: funciona no Windows
        path = Path(d) / "captura.pcap"
        save(packets, str(path))
        return path.read_bytes()


def save(packets, path: str) -> None:
    wrpcap(path, packets)
