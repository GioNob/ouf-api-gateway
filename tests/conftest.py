import os


def pytest_configure(config):
    if os.getenv('GITHUB_ACTIONS') == 'true' or os.getenv('OUF_CHECK_SKIPS') == '1':
        from tests.ci_skips import SkipAudit
        config.pluginmanager.register(SkipAudit())
