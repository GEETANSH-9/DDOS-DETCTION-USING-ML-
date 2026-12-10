from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "day1"


@pytest.fixture(scope="session")
def fixture_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def day1(fixture_dir):
    from ddos_detection.io import read_day

    return read_day(fixture_dir, "01-12")
