"""The live gate compares bundles with and without the source conversation. Check the comparison offline."""
import json

from tests.release_bundle_fixture import without_source_pages
from tests.test_ths_page_route_contract import bundle, release_flags


def test_published_page_without_source(tmp_path):
    flags = release_flags()
    pages = []
    for source in (False, True):
        folder = tmp_path / str(source)
        folder.mkdir()
        bundle(folder, **dict(flags, include_source_api_conversation=source))
        page, = (r['body'] for r in json.loads((folder / 'bundle.json').read_bytes())['resources']
                 if r['id'] == 'trusted-human-onboarding-review')
        pages.append(page)
    plain, conversation = pages
    assert plain != conversation
    assert without_source_pages(conversation) == plain == without_source_pages(plain)
