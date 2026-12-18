import socket

from typosquat_monitor import resolver


def test_resolve_returns_unique_sorted_ips(monkeypatch) -> None:
    fake_result = [
        (socket.AF_INET, 0, 0, "", ("2.2.2.2", 0)),
        (socket.AF_INET, 0, 0, "", ("1.1.1.1", 0)),
        (socket.AF_INET, 0, 0, "", ("2.2.2.2", 0)),  # duplikat
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port: fake_result)

    assert resolver.resolve("example.com") == ["1.1.1.1", "2.2.2.2"]

def test_resolve_returns_empty_list_for_unknown_domain(monkeypatch) -> None:
    def fake(host, port):
        raise socket.gaierror()
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    assert resolver.resolve("finnesikke.com") == []