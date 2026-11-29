"""
Shared test isolation. run_pipeline() writes an audit log, so every test
that calls it, directly or through the CLI, would otherwise write to the
real default location in the user state directory. Both the explicit path
and the two variables the default is derived from are redirected.
"""

import pytest


def pytest_configure(config):
    """Skipped tests print their reason (some deploy tests need tools such as
    logrotate), without having to pass -rs."""
    if "s" not in config.option.reportchars:
        config.option.reportchars += "s"


def _redirect(patch: pytest.MonkeyPatch, root):
    path = root / "audit-log" / "audit.jsonl"
    patch.setenv("CIEM_AUDIT_LOG_PATH", str(path))
    patch.setenv("XDG_STATE_HOME", str(root / "xdg-state"))
    patch.setenv("HOME", str(root / "home"))
    patch.delenv("CIEM_PUSHGATEWAY_URL", raising=False)
    return path


@pytest.fixture(scope="session", autouse=True)
def _session_audit_isolation(tmp_path_factory):
    # Module-scoped fixtures run before function-scoped ones, so the
    # per-test fixture below would not cover them.
    with pytest.MonkeyPatch.context() as patch:
        _redirect(patch, tmp_path_factory.mktemp("session"))
        yield


@pytest.fixture(autouse=True)
def audit_log_path(tmp_path, monkeypatch):
    """This test's own audit log."""
    return _redirect(monkeypatch, tmp_path)
