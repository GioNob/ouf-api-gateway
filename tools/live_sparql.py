"""The typed slots of the existing discovery grammar, restricted for live use."""
import re

from tools import semantic_provider_relay as relay
from tools.semantic_provider_boundary import ProviderRequestDenied, _HTTP_IRI


def require(condition):
    if not condition:
        raise ProviderRequestDenied('TERM_OR_SCOPE_REJECTED')


class Profile:
    def __init__(self, entry):
        self.graph = entry['graph']
        self.namespaces = entry['namespaces']
        self.metadata = entry['metadataPrefixes']
        for values in (self.namespaces, self.metadata):
            require(isinstance(values, list) and len(values) <= 32 and len(set(values)) == len(values))
            for prefix in values:
                require(_HTTP_IRI.fullmatch(prefix) and prefix.endswith(('/', '#')) and len(prefix) <= 2048)
        require(self.namespaces and _HTTP_IRI.fullmatch(self.graph) and len(self.graph) <= 2048)

    def identifier(self, value):
        for prefix in self.namespaces:
            if value.startswith(prefix):
                local = value[len(prefix):]
                if len(local) <= 160 and re.fullmatch(r'[\w-]+(?:[/#.-][\w-]+){0,7}', local):
                    return
        raise ProviderRequestDenied('IDENTIFIER_REJECTED')

    def prefix(self, value, metadata):
        if metadata:
            require(value in self.metadata)
        elif value not in self.namespaces:
            self.identifier(value[:-1])

    @staticmethod
    def terms(values):
        require(1 <= len(values) <= 3)
        for word in values:
            require(2 <= len(word) <= 32 and all(part.isalpha() for part in word.split('_')))

    @staticmethod
    def words(alternatives):
        for group in alternatives:
            for word, _ in group:
                require(2 <= len(word) <= 32 and word.isalpha())
        return 3  # Count roots before the grammar expands synonyms.

    def prepare(self, operation, binding, body):
        if operation == 'search':
            prepared = relay.prepare_search(binding, body, self)
            send = relay.send_search
        else:
            prepared = relay.prepare_fetch(binding, body, self)
            send = relay.send_fetch
        return lambda: send(binding, prepared)
