package vm

// DRWAManagerAddress is the reserved identity of DRWA_SYSTEM_MANAGER, the
// permanent manager of every regulated token (owner decision 53, option A, of
// 29 November 2026). It has upstream's reserved system-contract form with
// index 7. No system contract is installed at it, and its 32 bytes are not a
// point of the Ed25519 curve, so no signature can verify for it as a sender.
//
// PORT CHECK: at every port to a newer upstream release, confirm that upstream
// has not taken index 7 of this form (address.go in this package and every
// registration in vm/factory); if it has, stop and ask the owner. Indices in
// upstream use at the pinned baseline: 0 staking, 1 validator, 2 ESDT,
// 3 governance, 4 delegation manager.
var DRWAManagerAddress = []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 255, 255}
