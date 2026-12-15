package drwa

import (
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
)

// interpretSyntheticC01Terminal is the DRWA-owned C01 field projection for
// the versioned Owner216 correction to the X56-ADMITted localnet terminal
// profile (x57-c2j-terminal-preimage-20261213/r3-owner216/
// AMENDMENT_FOR_REVIEW.md). This v2 interpretation is PENDING X56 re-ADMIT.
// It is supplied at
// terminalD2Profile's one swap point; no ordinary or admitted operation calls
// it. SYNTHETIC — localnet/in-process only; does not satisfy any authentic-
// source requirement (entry 296).
func interpretSyntheticC01Terminal(codec *registrationRecords, b *cebBody) ([8][]byte, error) {
	var groups [8][]byte
	if codec == nil || b == nil {
		return groups, errTerminalD2
	}
	// Owner216 owns the exact tagged inner bytes of CEB fields 7 and 11.
	// The former one-byte capability and untagged holder projection must
	// refuse before it can contribute to a terminal commitment.
	if _, err := decodeC01PolicyData(codec, b); err != nil {
		return groups, errTerminalD2
	}
	var err error
	groups[0], err = codec.frame([]byte(core.ESDTType(b.tokenType).String()), []byte(cebManagerProfile))
	if err != nil {
		return groups, errTerminalD2
	}
	groups[1] = b.closurePlan
	groups[2] = b.windDownMatrix
	groups[3], err = codec.frame(b.supplyOrigin, binary.BigEndian.AppendUint32(nil, b.supplyOriginShard))
	if err != nil {
		return groups, errTerminalD2
	}
	groups[4] = []byte{0}
	if b.terminalBurnWithoutOriginSignature {
		groups[4][0] = 1
	}
	groups[5], err = codec.frameBatch(true, []byte{1}, b.capabilityMatrix)
	if err != nil {
		return groups, errTerminalD2
	}
	groups[6] = b.administrativeTransferTable
	factors, err := codec.unframe(b.holderFactorProfile, 7)
	if err != nil {
		return groups, errTerminalD2
	}
	crime, err := codec.unframe(b.financialCrimePolicy, 3)
	if err != nil {
		return groups, errTerminalD2
	}
	travel, err := codec.unframe(b.travelRule, 2)
	if err != nil {
		return groups, errTerminalD2
	}
	if _, err = codec.unframe(b.commitments, 4); err != nil {
		return groups, errTerminalD2
	}
	restrictionFields := make([][]byte, 0, 6)
	restrictionFields = append(restrictionFields, crime...)
	restrictionFields = append(restrictionFields, travel...)
	restrictionFields = append(restrictionFields, b.commitments)
	restrictions, err := codec.frame(restrictionFields...)
	if err != nil {
		return groups, errTerminalD2
	}
	holderFields := make([][]byte, 0, 9)
	holderFields = append(holderFields, factors...)
	holderFields = append(holderFields, b.eligibilityPolicy, restrictions)
	groups[7], err = codec.frame(holderFields...)
	if err != nil {
		return groups, errTerminalD2
	}
	return groups, nil
}
