"""Static original-return site checks; no collector or observer is started."""

import unittest

import sp218_collector_profile as profile


def native(error_first=True):
    head = ("TEXT github.com/multiversx/mx-chain-go/process/block/preprocess."
            "(*scheduledTxsExecution).GetScheduledRootHashForHeaderWithEpoch(SB) source.go\n"
            "  scheduledTxsExecution.go:521 0x1000 55 PUSHQ BP\n"
            "  scheduledTxsExecution.go:525 0x1010 e8 CALL github.com/multiversx/"
            "mx-chain-go/process/block/preprocess.(*scheduledTxsExecution)."
            "getScheduledInfoForHeader(SB)\n")
    error = "  scheduledTxsExecution.go:527 0x1020 c3 RET\n"
    success = "  scheduledTxsExecution.go:532 0x1030 c3 RET\n"
    tail = ("  scheduledTxsExecution.go:521 0x1040 e8 CALL "
            "runtime.morestack_noctxt.abi0(SB)\n"
            "  scheduledTxsExecution.go:521 0x1045 e9 JMP github.com/multiversx/"
            "mx-chain-go/process/block/preprocess.(*scheduledTxsExecution)."
            "GetScheduledRootHashForHeaderWithEpoch(SB)\n")
    return head + (error + success if error_first else success + error) + tail


class NativeSitesTests(unittest.TestCase):
    def test_disassembly_must_match_exact_elf_output(self):
        with self.assertRaisesRegex(ValueError, "disassembly differs"):
            profile.verify_disassembly(native().encode(), b"stale saved disassembly")
        profile.verify_disassembly(native().encode(), native().encode())

    def test_two_outer_returns_in_either_compiler_order(self):
        for order in (True, False):
            result = profile.parse_native(native(order))
            self.assertEqual(result["entry_pc"], "0x1000")
            self.assertEqual(result["error_pc"], "0x1020")
            self.assertEqual(result["success_pc"], "0x1030")
            self.assertEqual(result["outer_return_count"], 2)

    def test_missing_return_refused(self):
        with self.assertRaisesRegex(ValueError, "outer return"):
            profile.parse_native(native().replace(
                "  scheduledTxsExecution.go:527 0x1020 c3 RET\n", ""))

    def test_extra_return_refused(self):
        with self.assertRaisesRegex(ValueError, "outer return"):
            profile.parse_native(native() +
                                 "  scheduledTxsExecution.go:532 0x1050 c3 RET\n")

    def test_helper_or_growth_is_not_a_completion(self):
        result = profile.parse_native(native())
        self.assertEqual(result["helper_calls"], 1)
        self.assertEqual(result["stack_growth_calls"], 1)
        with self.assertRaisesRegex(ValueError, "helper call"):
            profile.parse_native(native().replace("getScheduledInfoForHeader(SB)",
                                                  "otherHelper(SB)"))

    def test_attach_offsets_use_executable_load_segment(self):
        program_headers = ("  LOAD 0x00e000 0x000000000040e000 0x000000000040e000 "
                           "0x002000 0x002000 R E 0x1000\n")
        segment = profile.executable_segment(program_headers)
        self.assertEqual(profile.file_offset("0x40e123", segment), "0xe123")
        with self.assertRaisesRegex(ValueError, "outside executable"):
            profile.file_offset("0x40dfff", segment)


if __name__ == "__main__":
    unittest.main()
