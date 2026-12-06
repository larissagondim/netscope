"""Testes da captura em tempo real.

Há três níveis:

* módulo ``netscope.capture`` com o ``sniff`` do Scapy substituído (roda em qualquer máquina);
* interface Streamlit (``AppTest``) com a captura simulada: botão, mensagens de erro e download;
* captura real na interface de loopback (marcador ``live``), que precisa de privilégios:

      sudo .venv/bin/python -B -m pytest -m live -p no:cacheprovider

  Sem privilégios esses testes são pulados.
"""
from __future__ import annotations

import socket
import threading
import time
from pathlib import Path
from unittest import mock

import pytest
from scapy.all import DNS, DNSQR, conf, rdpcap, sniff

from netscope import anomalies, capture, protocols, stats
from netscope.parser import load_packets, load_pcap

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def example_pcap(tmp_path_factory):
    from scripts.gerar_pcap_exemplo import main
    path = tmp_path_factory.mktemp("pcap") / "exemplo.pcap"
    main(str(path))
    return path


# --------------------------------------------------------------------------- #
# Módulo de captura (sniff simulado)
# --------------------------------------------------------------------------- #
def test_live_capture_arguments(monkeypatch):
    calls = []
    monkeypatch.setattr(capture, "sniff", lambda **kw: calls.append(kw) or [])
    capture.live_capture("eth0", 50, 5, "tcp port 443")
    capture.live_capture(None, 10, 1, "   ")
    capture.live_capture("", 10, 1, None)
    assert calls[0] == {"iface": "eth0", "count": 50, "timeout": 5, "filter": "tcp port 443", "store": True}
    assert calls[1]["filter"] is None and calls[1]["iface"] is None  # filtro em branco = sem filtro
    assert calls[2]["iface"] is None and calls[2]["filter"] is None


@pytest.mark.skipif(capture.LoopbackListenSocket is None, reason="só no Linux")
def test_loopback_uses_socket_without_outgoing_copies(monkeypatch):
    calls = []
    monkeypatch.setattr(capture, "sniff", lambda **kw: calls.append(kw) or [])
    capture.live_capture(conf.loopback_name, 10, 1)
    capture.live_capture("eth0", 10, 1)
    assert calls[0]["L2socket"] is capture.LoopbackListenSocket
    assert "L2socket" not in calls[1]


def test_live_capture_permission_error(monkeypatch):
    def denied(**kw):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(capture, "sniff", denied)
    with pytest.raises(PermissionError):
        capture.live_capture("lo", 1, 1)


def test_replayed_capture_matches_saved_pcap(monkeypatch, example_pcap):
    # O sniff do Scapy relendo um arquivo (offline) entrega os pacotes como numa captura ao vivo.
    # A análise feita em memória deve ser idêntica à do .pcap que o usuário baixa em "Salvar captura".
    monkeypatch.setattr(capture, "sniff", lambda iface, **kw: sniff(offline=str(example_pcap), **kw))
    pkts = capture.live_capture(None, count=400, timeout=5, bpf=None)
    assert len(pkts) == 400

    live = load_packets(pkts)
    saved = load_pcap(capture.to_pcap_bytes(pkts))
    assert len(saved.df) == len(live.df) == 400
    assert saved.raw == live.raw
    cols = ["no", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "length", "info"]
    assert saved.df[cols].equals(live.df[cols])
    assert (saved.df["rel_time"] - live.df["rel_time"]).abs().max() < 1e-5
    assert stats.protocol_distribution(saved.df).equals(stats.protocol_distribution(live.df))
    assert protocols.tcp_sessions(saved.df).equals(protocols.tcp_sessions(live.df))
    a, b = anomalies.detect_all(saved.df), anomalies.detect_all(live.df)
    assert list(a["tipo"]) == list(b["tipo"]) and not a.empty


def test_live_capture_respects_count(monkeypatch, example_pcap):
    monkeypatch.setattr(capture, "sniff", lambda iface, **kw: sniff(offline=str(example_pcap), **kw))
    assert len(capture.live_capture(None, count=25, timeout=5)) == 25


def test_empty_capture():
    cap = load_packets([])
    assert cap.df.empty and cap.raw == []
    assert len(load_pcap(capture.to_pcap_bytes([])).df) == 0


def test_interfaces_helpers():
    names = capture.interfaces()
    assert isinstance(names, list) and all(isinstance(n, str) for n in names)
    assert names == sorted(names)
    assert capture.describe("interface-que-nao-existe") == "interface-que-nao-existe"
    for n in names:
        assert capture.describe(n).startswith(n)


# --------------------------------------------------------------------------- #
# Interface Streamlit com a captura simulada
# --------------------------------------------------------------------------- #
def _app_in_live_mode(mode="Lote"):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.run()
    at.sidebar.radio(key="capture_source").set_value("Captura ao vivo").run()
    at.sidebar.radio(key="live_mode").set_value(mode).run()
    assert not at.exception
    return at


def _start(at):
    next(b for b in at.sidebar.button if "Iniciar" in b.label).click().run()
    assert not at.exception


def _downloads(at):
    return [b for b in at.sidebar.get("download_button")]


def test_app_live_capture_flow(example_pcap):
    pkts = list(rdpcap(str(example_pcap)))[:300]
    with mock.patch.object(capture, "live_capture", return_value=pkts) as live, \
            mock.patch.object(capture, "interfaces", return_value=["eth0", "lo"]):
        at = _app_in_live_mode()
        assert not _downloads(at)
        at.sidebar.selectbox[0].set_value("lo")
        at.sidebar.text_input[0].set_value("tcp or udp")
        _start(at)
        assert live.call_args.args == ("lo", 500, 30, "tcp or udp")
        metrics = {m.label: m.value for m in at.metric}
        assert metrics["Pacotes"] == "300"
        assert len(_downloads(at)) == 1  # "Salvar captura (.pcap)"
        # a captura continua disponível em uma nova execução do script (ex.: ao trocar de aba ou filtro)
        at.run()
        assert {m.label: m.value for m in at.metric}["Pacotes"] == "300"


def test_app_live_capture_permission_denied():
    with mock.patch.object(capture, "live_capture", side_effect=PermissionError(1, "Operation not permitted")):
        at = _app_in_live_mode()
        _start(at)
        assert any("Permissão negada" in e.value for e in at.sidebar.error)
        assert not at.metric


def test_app_live_capture_other_error():
    with mock.patch.object(capture, "live_capture", side_effect=OSError("No such device")):
        at = _app_in_live_mode()
        _start(at)
        assert any("Falha na captura" in e.value and "No such device" in e.value for e in at.sidebar.error)


def test_app_live_capture_empty():
    with mock.patch.object(capture, "live_capture", return_value=[]):
        at = _app_in_live_mode()
        _start(at)
        assert not at.metric
        assert "Captura sem pacotes" in "".join(h.proto.body for h in at.get("html"))
        assert not _downloads(at)


# --------------------------------------------------------------------------- #
# Captura real na loopback (precisa de privilégios)
# --------------------------------------------------------------------------- #
def _free_port(kind=socket.SOCK_DGRAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _capture_while(traffic, bpf: str, count: int, timeout: int = 10):
    """Roda ``live_capture`` na loopback em segundo plano enquanto ``traffic()`` gera pacotes."""
    result: dict = {}

    def run():
        try:
            result["pkts"] = capture.live_capture(conf.loopback_name, count, timeout, bpf)
        except PermissionError:
            result["denied"] = True
        except Exception as exc:  # noqa: BLE001
            result["error"] = exc

    th = threading.Thread(target=run)
    th.start()
    time.sleep(1.0)  # tempo para o socket de captura abrir
    if not result:
        traffic()
    th.join(timeout + 5)
    if result.get("denied"):
        pytest.skip("captura ao vivo precisa de root/Administrador")
    if "error" in result:
        raise result["error"]
    return load_packets(result["pkts"])


@pytest.mark.live
def test_real_capture_udp_dns_on_loopback():
    port = _free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", port))

    def traffic():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            for i in range(3):
                q = bytes(DNS(id=0x100 + i, qd=DNSQR(qname=f"teste{i}.netscope.local")))
                cli.sendto(q, ("127.0.0.1", port))
                data, addr = srv.recvfrom(2048)
                resp = DNS(data)
                resp.qr, resp.rcode = 1, 3  # NXDOMAIN
                srv.sendto(bytes(resp), addr)
                cli.recvfrom(2048)

    try:
        cap = _capture_while(traffic, f"udp port {port}", count=6)
    finally:
        srv.close()
    df = cap.df
    assert len(df) == 6
    assert set(df["transport"]) == {"UDP"}
    assert set(df["src_ip"]) | set(df["dst_ip"]) == {"127.0.0.1"}
    # consultas e respostas alternadas: cliente → servidor → cliente…
    assert list(df["dst_port"] == port) == [True, False] * 3
    assert (df["payload_len"] > 12).all()  # cabeçalho DNS (12 B) + pergunta
    assert df["rel_time"].is_monotonic_increasing


@pytest.mark.live
def test_real_capture_tcp_handshake_on_loopback():
    port = _free_port(socket.SOCK_STREAM)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen()

    def traffic():
        cli = socket.create_connection(("127.0.0.1", port))
        conn, _ = srv.accept()
        cli.sendall(b"GET /netscope HTTP/1.1\r\nHost: localhost\r\n\r\n")
        conn.recv(1024)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        cli.recv(1024)
        cli.close()
        conn.close()
        time.sleep(0.3)

    try:
        cap = _capture_while(traffic, f"tcp port {port}", count=200, timeout=4)
    finally:
        srv.close()
    df = cap.df
    sess = protocols.tcp_sessions(df)
    assert len(sess) == 1
    s = sess.iloc[0]
    assert s["handshake"] == "Completo" and s["encerramento"] == "FIN (encerrada)"
    assert s["porta_servidor"] == port and s["rtt_handshake_ms"] >= 0
    http = protocols.http_messages(df)
    assert list(http["http_type"]) == ["request", "response"]
    assert http.iloc[0]["http_uri"] == "/netscope" and http.iloc[1]["http_status"] == "200"
    assert anomalies.detect_all(df).empty


# --------------------------------------------------------------------------- #
# Captura contínua (LiveSession)
# --------------------------------------------------------------------------- #
class FakeSource:
    """Fonte que imita um socket de captura: entrega ``pkts`` aos poucos e depois fica ociosa (sem EOF),
    como uma interface sem tráfego. ``fail`` faz o ``recv`` levantar a exceção ao terminar os pacotes."""

    def __init__(self, pkts=(), per_call_delay=0.0, fail=None):
        self.pkts, self.i, self.delay, self.fail, self.closed = list(pkts), 0, per_call_delay, fail, False

    def select(self, socks, timeout):
        if self.i >= len(self.pkts):
            if self.fail:
                return socks
            time.sleep(timeout)  # nada chegou
            return []
        time.sleep(self.delay)
        return socks

    def recv(self):
        if self.i >= len(self.pkts):
            raise self.fail
        p = self.pkts[self.i].copy()
        p.time = time.time()
        self.i += 1
        return p

    def close(self):
        self.closed = True


def _wait(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while not cond() and time.monotonic() < end:
        time.sleep(0.02)
    return cond()


def test_session_reads_source_until_end(example_pcap):
    from scapy.all import PcapReader
    s = capture.LiveSession(source=PcapReader(str(example_pcap))).start()
    assert _wait(lambda: not s.running)
    assert s.stop_reason == "fim da fonte" and s.error is None
    snap, ref = s.snapshot(), load_pcap(str(example_pcap))
    cols = ["no", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "length", "info"]
    assert snap.df[cols].equals(ref.df[cols]) and snap.raw == ref.raw
    assert len(load_pcap(s.to_pcap_bytes()).df) == 1225


def test_session_packet_limit(example_pcap):
    from scapy.all import PcapReader
    s = capture.LiveSession(source=PcapReader(str(example_pcap)), max_packets=100).start()
    assert _wait(lambda: not s.running)
    assert len(s) == 100 and s.stop_reason == "limite de pacotes atingido"


def test_session_is_incremental_and_stops_quickly(example_pcap):
    src = FakeSource(list(rdpcap(str(example_pcap)))[:40], per_call_delay=0.01)
    s = capture.LiveSession(source=src).start()
    assert _wait(lambda: 0 < len(s) < 40, 2)  # parte dos pacotes já disponível antes do fim
    first = len(s.snapshot().df)
    assert _wait(lambda: len(s) == 40)
    assert len(s.snapshot().df) == 40 > first
    assert s.snapshot() is s.snapshot()  # sem pacotes novos, o snapshot é reaproveitado
    t0 = time.monotonic()
    s.stop()
    assert time.monotonic() - t0 < 1.0 and not s.running
    assert s.stop_reason == "parada pelo usuário" and src.closed


def test_session_time_limit():
    s = capture.LiveSession(source=FakeSource(), max_seconds=0.3).start()
    assert _wait(lambda: not s.running, 3)
    assert s.stop_reason == "tempo máximo atingido" and len(s) == 0 and s.snapshot().df.empty


def test_session_error_in_capture(example_pcap):
    src = FakeSource(list(rdpcap(str(example_pcap)))[:5], fail=OSError("Network is down"))
    s = capture.LiveSession(source=src).start()
    assert _wait(lambda: not s.running)
    assert isinstance(s.error, OSError) and s.stop_reason == "erro na captura" and len(s) == 5


def test_session_permission_error_on_start(monkeypatch):
    def denied(self):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(capture.LiveSession, "_open", denied)
    s = capture.LiveSession("eth0")
    with pytest.raises(PermissionError):
        s.start()
    assert not s.running


@pytest.fixture
def fake_sessions(example_pcap, monkeypatch):
    """Faz a interface criar LiveSessions com uma fonte simulada; devolve a lista de sessões criadas."""
    pkts, created, real = list(rdpcap(str(example_pcap))), [], capture.LiveSession

    def factory(iface, bpf, max_seconds):
        created.append(real(iface, bpf, max_seconds=max_seconds, source=FakeSource(pkts, per_call_delay=0.002)))
        created[-1].args = (iface, bpf, max_seconds)
        return created[-1]

    monkeypatch.setattr(capture, "LiveSession", factory)
    yield created
    for s in created:
        s.stop()


def test_app_continuous_capture_flow(fake_sessions):
    at = _app_in_live_mode("Contínua")
    at.sidebar.selectbox[0].set_value(None)
    at.sidebar.text_input[0].set_value("tcp or udp")
    _start(at)
    sess = fake_sessions[0]
    assert sess.args == (None, "tcp or udp", 300)
    assert [b.label for b in at.sidebar.button] == ["Parar captura"]
    assert not at.tabs  # só o painel ao vivo enquanto captura

    assert _wait(lambda: len(sess) > 50)
    at.run()
    n1 = int(at.metric[0].value.replace(",", ""))
    assert n1 > 0 and not at.exception
    assert _wait(lambda: len(sess) > n1 + 50)
    at.run()
    assert int(at.metric[0].value.replace(",", "")) > n1  # o painel acompanha a captura

    next(b for b in at.sidebar.button if "Parar" in b.label).click().run()
    assert not at.exception and not sess.running
    assert at.tabs  # análise completa nas abas
    assert {m.label: m.value for m in at.metric}["Pacotes"] == f"{len(sess):,}"
    assert any("parada pelo usuário" in c.value for c in at.sidebar.caption)
    assert len(_downloads(at)) == 1


def test_app_continuous_capture_permission_denied(monkeypatch):
    def denied(*a, **kw):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(capture, "LiveSession", denied)
    at = _app_in_live_mode("Contínua")
    _start(at)
    assert any("Permissão negada" in e.value for e in at.sidebar.error)
    assert [b.label for b in at.sidebar.button] == ["Iniciar captura"]


@pytest.mark.live
def test_real_continuous_capture_detects_scan_while_running():
    # Varredura "connect" de 200 portas na loopback: o alerta deve aparecer antes de a captura parar
    try:
        s = capture.LiveSession(conf.loopback_name, "tcp").start()
    except PermissionError:
        pytest.skip("captura ao vivo precisa de root/Administrador")
    try:
        for port in range(1, 201):
            with socket.socket() as c:
                c.settimeout(0.5)
                c.connect_ex(("127.0.0.1", port))
        assert _wait(lambda: len(s) >= 400), (len(s), s.dropped)
        assert s.running
        an = anomalies.detect_all(s.snapshot().df)
        assert "Varredura de portas" in set(an["tipo"])
    finally:
        s.stop()
    df = s.snapshot().df
    assert not df.duplicated(subset=["src_port", "dst_port", "tcp_flags"]).any()  # loopback sem cópias
