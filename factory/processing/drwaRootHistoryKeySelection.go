package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"

	"github.com/multiversx/mx-chain-core-go/core"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Exact SHA-256 identities of Q03's three history_key_hex coordinates,
// independently ADMITted by X65 for SYNTHETIC localnet engineering only.
// Source: x65-r1-x54-root-history-keys-20261215/ADMIT.txt and X43 BA-023
// KEY_MATRIX.tsv. These do not authenticate an actual production allocation.
const (
	q03SyntheticAdminHistoryKeySHA256    = "97fb6c320958f5eeff5272ee6c2c647be28a0b9c900b7ce9d67f88f565674326"
	q03SyntheticRecoveryHistoryKeySHA256 = "5b13facb6c3fd48e3290e4027480160757ec8e984b3164c00852a36ee8a66a27"
	q03SyntheticNetworkHistoryKeySHA256  = "ad37d7ec02d73a212ffb0ff335114146f035f7c2e938284a858e637b020deaa5"
)

// selectSyntheticRootHistoryKey takes the physical allocation only from the
// externally pinned startup overlay included in the sealed localnet package.
// With no explicit selection it returns nil, which keeps the native reader
// closed. A partial, foreign or noncanonical selection refuses construction.
func selectSyntheticRootHistoryKey(candidate *factoryCore.DRWAConfigurationCandidate) ([]byte, error) {
	inputs, classified := candidate.SyntheticLifecycleInputs()
	if !classified {
		return nil, nil
	}
	hexKeys := [3]string{inputs.RootHistoryKeyAdminHex, inputs.RootHistoryKeyRecoveryHex, inputs.RootHistoryKeyNetworkHex}
	if inputs.RootHistorySelectedLineage == 0 && hexKeys == [3]string{} {
		return nil, nil
	}
	if inputs.RootHistorySelectedLineage < 1 || inputs.RootHistorySelectedLineage > 3 {
		return nil, drwa.ErrRootEffectivity
	}
	var keys [3][]byte
	expected := [3]string{q03SyntheticAdminHistoryKeySHA256, q03SyntheticRecoveryHistoryKeySHA256, q03SyntheticNetworkHistoryKeySHA256}
	for i, encoded := range hexKeys {
		key, err := hex.DecodeString(encoded)
		if err != nil || len(key) == 0 || hex.EncodeToString(key) != encoded ||
			!bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) {
			return nil, drwa.ErrRootEffectivity
		}
		digest := sha256.Sum256(key)
		if hex.EncodeToString(digest[:]) != expected[i] {
			return nil, drwa.ErrRootEffectivity
		}
		keys[i] = key
	}
	return bytes.Clone(keys[inputs.RootHistorySelectedLineage-1]), nil
}
