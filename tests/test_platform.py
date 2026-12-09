from core.platform import get_machine_info


def test_machine_info_is_complete() -> None:
    info = get_machine_info()

    assert info.hostname
    assert info.os_name
    assert info.python_version
    assert info.cpu_count >= 1
    assert info.memory_gib > 0
    assert isinstance(info.administrator, bool)
