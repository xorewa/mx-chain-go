"""Explicit historical selector binding for the round-16 constructor composition.

The recorded r25 census remains historical. Current selection is locked to the
new whole-file digest; old census assertions reconstruct the old file identity
only after checking both identities and all affected recorded function bytes.
No historical coverage block is credited to the new file by this helper.
"""
import hashlib
import subprocess

ROUND16_REVIEW_SUBJECT = "532971d0f25c18a2153141368dcd57fccb3b15f4"
SOURCE = "factory/processing/processComponents.go"
OLD_SUBJECT = "f34a5b076b0f749b46cc1d9036c53f20aa8b6fca"
ROUND15_SUBJECT = "31deb9a3dab28731b0fd0502866709218603b78a"
ROUND15_HASH = "3db47c5f4bdb072be87e6ec3cd870a8b72a7f0cd63a5799f75a48e8f9b4df812"
OLD_HASH = "9e540de3f2c3e40641cd48a0d871683ac0d6acff8c51cd64ea8468cb1f2ba25c"
NEW_HASH = "518d0106675453c0d9a1ad0b647730fdef63c2989c52192aacb71616d566729e"


def historical_files(test, root, selectors, census, attribution):
    current = subprocess.check_output(
        ["git", "show", ROUND16_REVIEW_SUBJECT + ":" + SOURCE], cwd=root)
    old = subprocess.check_output(
        ["git", "show", OLD_SUBJECT + ":" + SOURCE], cwd=root)
    test.assertEqual(OLD_HASH, hashlib.sha256(old).hexdigest())
    test.assertEqual(NEW_HASH, hashlib.sha256(current).hexdigest())
    test.assertEqual(NEW_HASH, selectors["files"][SOURCE])
    round15 = subprocess.check_output(
        ["git", "show", ROUND15_SUBJECT + ":" + SOURCE], cwd=root)
    test.assertEqual(ROUND15_HASH, hashlib.sha256(round15).hexdigest())
    base_lines = round15.splitlines(keepends=True)
    old_lines = old.splitlines(keepends=True)
    new_lines = current.splitlines(keepends=True)
    affected = [f for f in census if f["source"] == SOURCE]
    test.assertEqual(23, len(affected))
    for fn in affected:
        test.assertEqual(OLD_HASH, fn["source_sha256"])
        start, end = fn["span"][0], fn["span"][2]
        if fn["name"] == "Create":
            # Round 15 already added one line inside this function. Preserve
            # the exact round-15 body; the old census must not be credited.
            test.assertNotEqual(old_lines[start-1:end], new_lines[start+1:end+3])
            test.assertEqual(base_lines[start-1:end+1], new_lines[start+1:end+3])
        else:
            test.assertEqual(old_lines[start-1:end], new_lines[start+2:end+3])
        # The source-mismatch path must not inherit stale r25 block credit.
        test.assertEqual(("reviewed_source_mismatch", {}),
                         attribution.match_function(
                             fn, {"sources": {fn["profile_file"]: NEW_HASH}}, {}))
    locks = dict(selectors["files"])
    locks[SOURCE] = OLD_HASH
    return locks

# The accepted Round 15 Git object has exactly the three historical r25 file
# hashes. A squashed development push need not retain the round-16 compose commits.
ROUND16B_OLD_HASHES = {
    "process/smartContract/process.go": "c2e2055dc290eb0c38e579fcfbb3ea769fa1e365d8dc4de57cc070008995076d",
    "process/smartContract/processorV2/processV2.go": "ed173b4a37e656763df202a71d794822466d21d10367753be8f07e95b746c2aa",
    "vm/systemSmartContracts/esdt.go": "5ed943cb3b4cb62a0a300c4998466cc4db71bda8aa028e115cee12433d5204bf",
}
ROUND16B_NEW_HASHES = {
    "process/smartContract/process.go": "bfc1661cde00ac2acee0c195f3d2950c3d5f7966d78f5e8990b6bcbe2a72321c",
    "process/smartContract/processorV2/processV2.go": "76698d6451ba603e3c5edf4137a27eadd4decf5ba6d3aadec5ba33c64684f0ca",
    "vm/systemSmartContracts/esdt.go": "42da34881a7c2517531fba58b3120829f30ec1fff69764733186132440f504be",
}
ROUND16B_REVIEW_COUNTS = dict(zip(ROUND16B_OLD_HASHES, (83, 97, 99)))


def round16b_historical_files(test, root, selectors, census, attribution):
    """Validate exact current and historical locks; do not translate old blocks."""
    locks = dict(selectors["files"])
    for source, old_hash in ROUND16B_OLD_HASHES.items():
        new_hash = ROUND16B_NEW_HASHES[source]
        old = subprocess.check_output(
            ["git", "show", ROUND15_SUBJECT + ":" + source], cwd=root)
        current = subprocess.check_output(
            ["git", "show", ROUND16_REVIEW_SUBJECT + ":" + source], cwd=root)
        test.assertEqual(old_hash, hashlib.sha256(old).hexdigest())
        test.assertEqual(new_hash, hashlib.sha256(current).hexdigest())
        test.assertEqual(new_hash, locks[source])
        affected = [f for f in census if f["source"] == source]
        test.assertEqual(ROUND16B_REVIEW_COUNTS[source], len(affected))
        for fn in affected:
            test.assertEqual(old_hash, fn["source_sha256"])
            test.assertEqual(("reviewed_source_mismatch", {}),
                             attribution.match_function(
                                 fn, {"sources": {fn["profile_file"]: new_hash}}, {}))
        # The previously reviewed formatting-only helper remains byte-identical;
        # its historical coordinate evidence is still not current coverage.
        if source == "process/smartContract/processorV2/processV2.go":
            fn, = [f for f in affected if f["name"] == "getBlockchainHookCountersString"]
            start, end = fn["span"][0], fn["span"][2]
            body = b"".join(old.splitlines(keepends=True)[start-1:end])
            test.assertEqual(1, current.count(body))
        locks[source] = old_hash
    return locks
