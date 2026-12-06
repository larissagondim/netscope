def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "live: captura pacotes de verdade na interface de loopback. Precisa de root/Administrador; "
        "sem privilégios, o teste é pulado.",
    )
