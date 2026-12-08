"""Materialize recorded historical selector bytes, never current-source locks."""
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile

# The round-16 successor tree contains every immutable r28-r46 selector input.
SUBJECT = "532971d0f25c18a2153141368dcd57fccb3b15f4"


def historical_checkout(test, repo, files):
    fixture = tempfile.TemporaryDirectory()
    test.addCleanup(fixture.cleanup)
    root = Path(fixture.name)
    queries = "".join(SUBJECT + ":" + name + "\n" for name in files)
    result = subprocess.run(["git", "cat-file", "--batch"], cwd=repo,
                            input=queries.encode(), capture_output=True, check=True)
    stream = io.BytesIO(result.stdout)
    for name, digest in files.items():
        path = root / name
        test.assertTrue(path.resolve().is_relative_to(root))
        header = stream.readline().split()
        test.assertEqual(3, len(header), name)
        test.assertEqual(b"blob", header[1], name)
        raw = stream.read(int(header[2]))
        test.assertEqual(b"\n", stream.read(1))
        test.assertEqual(digest, hashlib.sha256(raw).hexdigest(), name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    test.assertEqual(b"", stream.read())
    return root
