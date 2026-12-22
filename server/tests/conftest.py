import os
import sys
import tempfile
from pathlib import Path

# Tests get their own data folder, set before the server package is imported.
os.environ["BLACKARC_DATA"] = tempfile.mkdtemp(prefix="blackarc-test-")
os.environ.pop("BLACKARC_DB", None)
os.environ["BLACKARC_AUTO_REPORT"] = "0"   # finished tasks must not start report runs behind other tests' backs
sys.path.insert(0, str(Path(__file__).parent))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def llm_url():
    import fake_llm
    _, url = fake_llm.start()
    return url


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient
    from blackarc.api import app
    return TestClient(app)
