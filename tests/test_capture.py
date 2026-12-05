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
def _app_in_live_mode():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    at.run()
    at.sidebar.radio(key="capture_source").set_value("Captura ao vivo").run()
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
