"""Extract fail-closed static original-return sites from one exact Node ELF.

This never executes Node or attaches a probe. Its result binds only the
reviewed offline executable and disassembly, not a configured observer,
transport correlation, collector implementation, or live native return.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


NATIVE = ("github.com/multiversx/mx-chain-go/process/block/preprocess."
          "(*scheduledTxsExecution).GetScheduledRootHashForHeaderWithEpoch")
REQUIRED_SYMBOLS = (
    NATIVE,
    "github.com/multiversx/mx-chain-go/process/block/preprocess."
    "(*scheduledTxsExecution).getScheduledInfoForHeader",
    "github.com/multiversx/mx-chain-go/node.(*Node).getBlockRootHash",
    "github.com/multiversx/mx-chain-go/node.(*Node).addBlockCoordinatesToAccountQueryOptions",
    "github.com/multiversx/mx-chain-go/node/external/blockAPI."
    "(*baseAPIBlockProcessor).apiBlockToAlteredAccounts",
    *("github.com/multiversx/mx-chain-go/api/groups.(*addressGroup)." + name
      for name in ("getAccount", "getValueForKey", "getGuardianData",
                   "getESDTBalance", "getESDTNFTData")),
    "net/http.serverHandler.ServeHTTP",
    "github.com/gin-gonic/gin.(*Engine).ServeHTTP",
)
ROW = re.compile(r"^\s+([A-Za-z0-9_]+\.go):(\d+)\s+(0x[0-9a-f]+)\s+"
                 r"([0-9a-f]+)\s+(.+?)\s*$")
SYMBOL = re.compile(r"^\s*([0-9a-f]+)\s+[Tt]\s+(.+)$")
HEX = re.compile(r"^[0-9a-f]{64}$")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_disassembly(saved, regenerated):
    require(saved == regenerated, "saved disassembly differs from exact ELF")


def selected_nm(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    selected = []
    for line in raw.splitlines():
        match = SYMBOL.match(line)
        if match is not None and match.group(2) in REQUIRED_SYMBOLS:
            selected.append(line)
    return parse_symbols("\n".join(selected), None)


def parse_native(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    lines = raw.splitlines()
    require(len(lines) > 1 and lines[0].startswith("TEXT " + NATIVE + "(SB) "),
            "wrong native symbol")
    rows = []
    for line in lines[1:]:
        match = ROW.match(line)
        require(match is not None, "unparsed native instruction")
        source_file, source_line, pc, opcode, asm = match.groups()
        rows.append((source_file, int(source_line), pc, opcode, asm))
    require(rows and rows[0][:2] == ("scheduledTxsExecution.go", 521),
            "native entry unavailable")
    returns = [(source_file, line, pc) for source_file, line, pc, _, asm in rows
               if asm == "RET"]
    require(len(returns) == 2 and {(source_file, line) for source_file, line, _
                                   in returns} == {("scheduledTxsExecution.go", 527),
                                                   ("scheduledTxsExecution.go", 532)},
            "outer return set differs")
    helper = sum(source_file == "scheduledTxsExecution.go" and line == 525
                 and asm.startswith("CALL ")
                 and ".getScheduledInfoForHeader(SB)" in asm
                 for source_file, line, _, _, asm in rows)
    growth = sum(source_file == "scheduledTxsExecution.go" and line == 521
                 and asm == "CALL runtime.morestack_noctxt.abi0(SB)"
                 for source_file, line, _, _, asm in rows)
    reentry = sum(source_file == "scheduledTxsExecution.go" and line == 521
                  and asm.startswith("JMP " + NATIVE + "(SB)")
                  for source_file, line, _, _, asm in rows)
    require(helper == 1, "native helper call set differs")
    require(growth == 1 and reentry == 1, "stack growth path differs")
    # These are instruction addresses. build() maps them to exact ELF file
    # offsets; a live collector must still verify the loaded process image.
    return {"entry_pc": rows[0][2],
            "error_pc": next(pc for _, line, pc in returns if line == 527),
            "success_pc": next(pc for _, line, pc in returns if line == 532),
            "outer_return_count": len(returns), "helper_calls": helper,
            "stack_growth_calls": growth, "stack_growth_reentries": reentry}


def parse_symbols(raw, entry_pc):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    found = {}
    for line in raw.splitlines():
        match = SYMBOL.match(line)
        require(match is not None, "unparsed symbol row")
        pc, name = match.groups()
        require(name not in found, "duplicate symbol")
        found[name] = "0x" + pc
    require(set(found) == set(REQUIRED_SYMBOLS), "required symbol roster differs")
    if entry_pc is not None:
        require(found[NATIVE] == entry_pc, "native entry and symbol disagree")
    return found


def executable_segment(readelf_output):
    if isinstance(readelf_output, bytes):
        readelf_output = readelf_output.decode("utf-8")
    found = []
    for line in readelf_output.splitlines():
        words = line.split()
        if words and words[0] == "LOAD" and len(words) >= 9 and words[6:8] == ["R", "E"]:
            found.append({"file_offset": int(words[1], 16),
                          "virtual_address": int(words[2], 16),
                          "file_size": int(words[4], 16)})
    require(len(found) == 1, "executable LOAD segment differs")
    return found[0]


def file_offset(pc, segment):
    address = int(pc, 16)
    base = segment["virtual_address"]
    require(base <= address < base + segment["file_size"],
            "site outside executable LOAD segment")
    return hex(segment["file_offset"] + address - base)


def build(elf, native, symbols, expected_sha, go_bin, arm, source_commit):
    require(arm in ("candidate", "reference"), "unknown arm")
    require(HEX.fullmatch(expected_sha) is not None, "invalid expected ELF digest")
    require(re.fullmatch(r"[0-9a-f]{40}", source_commit) is not None,
            "invalid source commit")
    require(elf.is_file() and not elf.is_symlink(), "exact ELF unavailable")
    elf_raw = elf.read_bytes()
    require(digest(elf_raw) == expected_sha, "ELF digest differs")
    native_raw, symbols_raw = native.read_bytes(), symbols.read_bytes()
    sites = parse_native(native_raw)
    roster = parse_symbols(symbols_raw, sites["entry_pc"])
    env = dict(os.environ, GOTOOLCHAIN="local")
    go = str(go_bin.resolve())
    require(subprocess.check_output([go, "version"], text=True, env=env).startswith(
        "go version go1.26.11 "), "Go toolchain differs")
    regenerated_native = subprocess.check_output(
        [go, "tool", "objdump", "-s", "^" + re.escape(NATIVE) + "$", str(elf)], env=env)
    verify_disassembly(native_raw, regenerated_native)
    regenerated_nm = subprocess.check_output([go, "tool", "nm", str(elf)], env=env)
    require(roster == selected_nm(regenerated_nm), "saved symbol roster differs from exact ELF")
    build_id = subprocess.check_output([go, "tool", "buildid", str(elf)],
                                       text=True, env=env).strip()
    require(bool(build_id), "ELF build ID missing")
    program_headers = subprocess.check_output(["readelf", "-lW", str(elf)], env=env)
    executable = executable_segment(program_headers)
    attach = {name: file_offset(pc, executable) for name, pc in roster.items()}
    attach.update({"native_" + name: file_offset(sites[name], executable)
                   for name in ("entry_pc", "error_pc", "success_pc")})
    return {"schema": "sp218-static-collector-profile-v1", "status": "STATIC_ELF_ONLY",
            "arm": arm, "source_commit_declared": source_commit,
            "elf_sha256": expected_sha, "build_id": build_id,
            "native_objdump_sha256": digest(native_raw),
            "symbols_sha256": digest(symbols_raw), "native": sites,
            "symbols": roster, "program_headers_sha256": digest(program_headers),
            "executable_load": executable, "attach_file_offsets": attach,
            "limits": "no loaded-role, dispatch/ingress join, inlined-equivalent proof, or live return credit"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--native-objdump", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True)
    parser.add_argument("--expected-elf-sha256", required=True)
    parser.add_argument("--go-bin", type=Path, required=True)
    parser.add_argument("--arm", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(not args.out.exists(), "output already exists")
    result = build(args.elf, args.native_objdump, args.symbols,
                   args.expected_elf_sha256, args.go_bin, args.arm, args.source_commit)
    args.out.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"SP2-18 static collector profile refused: {exc}")
