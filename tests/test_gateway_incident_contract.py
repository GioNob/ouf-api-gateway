import json
import os
import re
from pathlib import Path

import pytest


def test_java_sample_matches_mcp_decoder():
    root = os.getenv("OUF_MCP_CHECKOUT")
    if not root:
        pytest.skip("requires MCP checkout")
    go = Path(root) / "internal/operational"
    sample = json.loads(Path("operational-owner/src/test/resources/incident-pages.json").read_text())
    fields = sample["resume"] | sample["continuationFields"]
    source = (go / "cursor_composer.go").read_text()
    decoder = source.split("type cursorOwnerPage struct {", 1)[1].split("\n}", 1)[0]
    def tags(text):
        return set(re.findall(r'json:"(\w+)', text))

    top, nested = decoder.split("Coverage ", 1)
    assert tags(top) == fields.keys() - {"coverage"}
    assert tags(nested) == fields["coverage"].keys() | {"coverage"}
    legacy = (go / "aggregator.go").read_text().split("func (a Aggregator) Incidents(", 1)[1]
    assert tags(legacy.split("\n}", 1)[0]) >= {"items", "partial", "truncated"}
    for key in ("priorityProfile", "cursorProfile", "bookmarkProfile"):
        assert fields[key] in source + (go / "publication_composer.go").read_text()
