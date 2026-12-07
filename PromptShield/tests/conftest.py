import pytest
from promptshield import limits

@pytest.fixture(autouse=True)
def fresh_work_limiter(monkeypatch):
    monkeypatch.setattr(limits,'limiter',limits.WorkLimiter())
