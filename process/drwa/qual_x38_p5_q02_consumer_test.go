package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// x38P5CEB binds the native D1 result and caller-supplied D2 parameter through
// the installed canonical CEB encoder. D2 remains X57-owned; this helper does
// not derive, select or approve it. The other unbound physical C01 fields are
// retained TEST-ONLY fixtures from the existing CEB qualification builder.
func x38P5CEB(t *testing.T, w *x38D1World, d1, d2 []byte, change func(*cebBody)) *sp238CEB {
	t.Helper()
	return sp238NewCEB(t, string(w.body.token), w.body.epoch, "preserve-and-close", func(b *cebBody) {
		b.programID = bytes.Clone(w.body.programID)
		b.tokenType = uint32(core.Fungible)
		b.transferMode = bytes.Clone(w.body.transferMode)
		b.capabilityMatrix = bytes.Clone(w.body.capabilityMatrix)
		b.eligibilityPolicy = bytes.Clone(w.body.eligibilityPolicy)
		b.supplyOrigin = bytes.Clone(w.body.supplyOrigin)
		b.supplyOriginShard = w.body.supplyOriginShard
		b.supplyAuthoritySetID = bytes.Clone(w.body.supplyAuthoritySetID)
		b.authorities = append(b.authorities, cebAuthority{purpose: bytes.Clone(w.selection.supplyAuthority.purpose),
			setID: bytes.Clone(w.selection.supplyAuthority.setID), version: w.selection.supplyAuthority.version,
			hash: bytes.Clone(w.selection.supplyAuthority.hash)})
		b.tokenAdminRoleBindings = bytes.Clone(w.body.tokenAdminRoleBindings)
		b.expectedTokenAdminStateHash = bytes.Clone(d1)
		b.terminalSemanticsHash = bytes.Clone(d2)
		if change != nil {
			change(b)
		}
	})
}

func x38P5InstallCurrent(t *testing.T, codec *registrationRecords, token []byte, epoch uint64, raw []byte) []byte {
	t.Helper()
	hash := codec.hasher.Compute(string(raw))
	identity, err := codec.frame(token)
	require.NoError(t, err)
	pointer, err := codec.frame(binary.BigEndian.AppendUint64(nil, epoch), hash)
	require.NoError(t, err)
	bodyKey, err := codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch))
	require.NoError(t, err)
	qualRecordPut(t, codec.state.accounts.(*qualNativeStore), append([]byte(currentLocalPointerPrefix), identity...), pointer)
	qualRecordPut(t, codec.state.accounts.(*qualNativeStore), append([]byte(currentLocalBodyPrefix), bodyKey...), raw)
	return hash
}

func x38P5TerminalHead(w *x38D1World, d2, cebHash []byte) terminalReadbackHead {
	return terminalReadbackHead{binding: SupplyEvidenceBinding{Token: bytes.Clone(w.body.token), CEBEpoch: w.body.epoch,
		CEBHash: bytes.Clone(cebHash), Action: []byte("TEST-ONLY-X57-D2-PARAMETER"), Closure: 1,
		OriginShard: w.body.supplyOriginShard}, semanticsHash: bytes.Clone(d2), origin: bytes.Clone(w.body.supplyOrigin),
		family: core.Fungible, profile: syntheticPreserveAndClose, lifecycle: "WIND_DOWN_SEALED", activation: "WindDownDeny",
		executionShards: 3, sealedConverged: true, adminComplete: true, retirementSingleton: true, noRecoveryFence: true}
}

// TestC2JDerivedAdminTerminalCEBHashes is P5-Q02-CHECK. It is a component
// consumer test only: no activation, post-activation ACK, OPEN, execution or
// authentic-source credit follows. The D2 bytes are a parameter until X57's
// producer lands; equality here cannot approve or manufacture that digest.
func TestC2JDerivedAdminTerminalCEBHashes(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	d1, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
	require.NoError(t, err)
	d2Parameter := w.codec.hasher.Compute("TEST ONLY X57 D2 PARAMETER; NOT A SELECTED DIGEST")
	canonical := x38P5CEB(t, w, d1.digest, d2Parameter, nil)
	decoded, err := decodeCEB(w.codec, canonical.raw)
	require.NoError(t, err)
	require.NoError(t, verifyNativeFTAdminTarget(w.codec, w.manager, w.reader, decoded, w.selection.executionShards))
	decoder, err := newCEBDecoder(w.codec)
	require.NoError(t, err)
	admin, err := decoder.AdminState(canonical.raw)
	require.NoError(t, err)
	require.Equal(t, d1.digest, admin.expectedStateHash)

	hash := x38P5InstallCurrent(t, w.codec, w.body.token, w.body.epoch, canonical.raw)
	account, err := w.codec.state.systemAccount()
	require.NoError(t, err)
	head := x38P5TerminalHead(w, d2Parameter, hash)
	require.NoError(t, readTerminalCurrentCEB(w.codec, account, head))

	// D1 consumer: every field of the installed D1 preimage is independently
	// hostile while the CEB retains the natively derived digest.
	d1Hostile := map[string]func(*x38D1World, *cebBody, *uint32){
		"token":         func(_ *x38D1World, b *cebBody, _ *uint32) { b.token = []byte("BAD-abcdef") },
		"epoch":         func(_ *x38D1World, b *cebBody, _ *uint32) { b.epoch++ },
		"manager":       func(v *x38D1World, _ *cebBody, _ *uint32) { v.manager = bytes.Repeat([]byte{0x71}, 32) },
		"token type":    func(v *x38D1World, _ *cebBody, _ *uint32) { v.reader.record.TokenType = []byte(core.SemiFungibleESDT) },
		"profile flags": func(v *x38D1World, _ *cebBody, _ *uint32) { v.reader.record.CanPause = true },
		"role bindings": func(_ *x38D1World, b *cebBody, _ *uint32) {
			b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
				core.ESDTRoleLocalBurn: {b.supplyOrigin}, core.ESDTRoleLocalMint: {b.supplyOrigin},
				core.ESDTRoleSetNewURI: {b.supplyOrigin}}, core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint, core.ESDTRoleSetNewURI)
		},
		"execution shards": func(_ *x38D1World, _ *cebBody, shards *uint32) { *shards = 2 },
		"digest field":     func(_ *x38D1World, b *cebBody, _ *uint32) { b.expectedTokenAdminStateHash[0] ^= 1 },
	}
	for name, hostile := range d1Hostile {
		t.Run("D1/"+name, func(t *testing.T) {
			v := x38D1WorldNew(t, nil)
			candidate := x38P5CEB(t, v, d1.digest, d2Parameter, nil)
			shards := v.selection.executionShards
			hostile(v, candidate.body, &shards)
			// The installed activation consumer accepts a decoded CEB body;
			// canonical re-encoding is independently exercised below.
			require.ErrorIs(t, verifyNativeFTAdminTarget(v.codec, v.manager, v.reader, candidate.body, shards), ErrSetupAdminState)
		})
	}

	// Canonical CEB field readback: both digest slots are exact-width, exact-
	// value fields. Missing, short, swapped and one-bit variants must fail the
	// installed decoder or their owning consumer.
	for name, change := range map[string]func(*cebBody){
		"D1 one bit": func(b *cebBody) { b.expectedTokenAdminStateHash[0] ^= 1 },
		"D2 one bit": func(b *cebBody) { b.terminalSemanticsHash[0] ^= 1 },
		"D1 missing": func(b *cebBody) { b.expectedTokenAdminStateHash = nil },
		"D2 missing": func(b *cebBody) { b.terminalSemanticsHash = nil },
		"D1 short":   func(b *cebBody) { b.expectedTokenAdminStateHash = b.expectedTokenAdminStateHash[:31] },
		"D2 short":   func(b *cebBody) { b.terminalSemanticsHash = b.terminalSemanticsHash[:31] },
		"D1 D2 swapped": func(b *cebBody) {
			b.expectedTokenAdminStateHash, b.terminalSemanticsHash = b.terminalSemanticsHash, b.expectedTokenAdminStateHash
		},
	} {
		t.Run("CEB/"+name, func(t *testing.T) {
			candidate := x38P5CEB(t, w, d1.digest, d2Parameter, change)
			body, decodeErr := decodeCEB(w.codec, candidate.raw)
			if decodeErr != nil {
				require.ErrorIs(t, decodeErr, errCEBBody)
				return
			}
			adminErr := verifyNativeFTAdminTarget(w.codec, w.manager, w.reader, body, w.selection.executionShards)
			candidateHash := x38P5InstallCurrent(t, w.codec, w.body.token, w.body.epoch, candidate.raw)
			terminalErr := readTerminalCurrentCEB(w.codec, account, x38P5TerminalHead(w, d2Parameter, candidateHash))
			require.True(t, adminErr != nil || terminalErr != nil, "at least the owning D1 or D2 consumer must refuse")
		})
	}

	// D2 readback also binds the non-digest terminal fields that the installed
	// consumer owns; D2 itself remains the unchanged X57 parameter.
	for name, change := range map[string]func(*cebBody){
		"closure profile": func(b *cebBody) {
			b.closurePlan, b.terminalBurnWithoutOriginSignature = []byte(syntheticBurnAndRetire), true
		},
		"supply origin": func(b *cebBody) { b.supplyOrigin = bytes.Repeat([]byte{0x72}, 32) },
		"origin shard":  func(b *cebBody) { b.supplyOriginShard = 2 },
		"token family":  func(b *cebBody) { b.tokenType = uint32(core.SemiFungible) },
		"token":         func(b *cebBody) { b.token = []byte("BAD-abcdef") },
		"epoch":         func(b *cebBody) { b.epoch++ },
	} {
		t.Run("D2 readback/"+name, func(t *testing.T) {
			candidate := x38P5CEB(t, w, d1.digest, d2Parameter, change)
			candidateHash := x38P5InstallCurrent(t, w.codec, w.body.token, w.body.epoch, candidate.raw)
			require.ErrorIs(t, readTerminalCurrentCEB(w.codec, account,
				x38P5TerminalHead(w, d2Parameter, candidateHash)), errTerminalEvidenceReadback)
		})
	}
}
