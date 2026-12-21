//go:build drwa_soak_qualification

package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
)

// VerifyFetchedQualifiedHolderFinalHead is the entry 329 soak's off-node form
// of ReadQualifiedHolderFinalHead (S-1/C-5, coordinator ruling): the soak
// checker fetches each protected system-account value at one final block
// through the node's existing final-state key read, GET
// /address/:address/key/:key?onFinalBlock=true (api/groups/addressGroup.go
// getKeyPath, getValueForKey -> node/node.go GetValueForKey ->
// node/nodeLoadAccounts.go loadUserAccountHandlerByPubKey ->
// AccountsRepository.GetAccountWithBlockInfo), and this runs the same checks
// over the fetched bytes. fetch must read every key at the same final block
// and return an empty value for an absent key. Qualification build only.
func VerifyFetchedQualifiedHolderFinalHead(fetch func(protectedKey []byte) ([]byte, error), marshaller marshal.Marshalizer,
	hasher hashing.Hasher, maxRecordBytes int, shard uint32, logicalKey []byte) (HolderQualifiedFinalHead, error) {
	if fetch == nil || check.IfNil(marshaller) || check.IfNil(hasher) || maxRecordBytes <= 0 || len(logicalKey) == 0 {
		return HolderQualifiedFinalHead{}, ErrHolderDecisionAdmission
	}
	records := &registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: maxRecordBytes}
	codec, err := newHolderRecordCodec(records, holderSyntheticFieldBytes)
	if err != nil {
		return HolderQualifiedFinalHead{}, err
	}
	return verifyQualifiedHolderFinal(fetch, records, codec, hasher, shard, logicalKey)
}
