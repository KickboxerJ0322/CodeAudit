"""CI-only independent syntax and graph equivalence verification."""
import sys
from pathlib import Path
from rdflib import Graph
from rdflib.compare import isomorphic

directory = Path(sys.argv[1])
for name in ("web", "history", "zap") + (("web-integration",) if "--integration" in sys.argv else ()):
    expected = Graph().parse(directory / (name + ".jsonld"), format="json-ld")
    actual = Graph().parse(directory / (name + ".ttl"), format="turtle")
    if not len(expected) or not isomorphic(expected, actual):
        raise SystemExit(f"{name}: RDF graph mismatch")
    print(f"{name}: {len(actual)} RDF triples; equivalent")
