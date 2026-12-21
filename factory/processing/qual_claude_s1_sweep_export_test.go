package processing

import (
	"math/big"
	"reflect"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/guardians"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
)

// ClaudeS1RegisteredToken stands in for one precondition only: that the
// given token is a registered DRWA member on this shard (the same stand-in
// as the EXT-5/6 cross-shard test): an in-process world cannot produce the
// canonical final registration record the shard registry admits
// (process/drwa/registrySettlement.go L99-127). After the factory's own
// block processor creator has built the native direct-holder owner, the
// registry source of the exact ShardClassification that owner holds
// (factory/processing/drwaDirectHolderOwner.go L67) answers "regulated" for
// that token and "ordinary" for any other. Nothing else is replaced. TEST ONLY.
func ClaudeS1RegisteredToken(pcf *processComponentsFactory, token string) {
	classification := pcf.drwaShardClassification
	if classification == nil {
		panic("the creator built no shard classification")
	}
	field := reflect.ValueOf(classification).Elem().FieldByName("source")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().
		Set(reflect.ValueOf(drwa.ShardRegistrySource(&claudeS1Registry{token: token})))
}

type claudeS1Registry struct{ token string }

func (r *claudeS1Registry) ClassifyToken(id []byte) (bool, error) { return string(id) == r.token, nil }
func (r *claudeS1Registry) IsInterfaceNil() bool                  { return r == nil }

// ClaudeS1HolderRoutePolicy reads, without changing anything, whether the
// node's holder admission has an installed native holder policy and whether
// that policy has a route-policy owner (process/drwa/holderNativeInstallation.go
// L26-30: the unexported field route, consulted at L268 and L299).
func ClaudeS1HolderRoutePolicy(pcf *processComponentsFactory) (policyInstalled, routeInstalled bool) {
	if pcf.drwaHolderDecisionAdmission == nil {
		return false, false
	}
	policy := pcf.drwaHolderDecisionAdmission.NativeHolderPolicy()
	if policy == nil {
		return false, false
	}
	return true, !reflect.ValueOf(policy).Elem().FieldByName("route").IsNil()
}

// ClaudeS1TxFee is the node's own economics fee of the transaction, the
// amount the native path charges a failed transaction's payer.
func ClaudeS1TxFee(pcf *processComponentsFactory, tx *transaction.Transaction) *big.Int {
	return pcf.coreData.EconomicsData().ComputeTxFee(tx)
}

// ClaudeS1MoveGas is the node's own native data/move gas of the transaction
// (the amount processorV2 subtracts before the builtin, prepareGasProvided).
func ClaudeS1MoveGas(pcf *processComponentsFactory, tx *transaction.Transaction) uint64 {
	return pcf.coreData.EconomicsData().ComputeGasLimit(tx)
}

// ClaudeS1GuardAccount gives the account the state a user reaches with
// SetGuardian and GuardAccount (process/guardian/guardedAccount.go: the
// guardians list under the protected key, marshalled with the node's
// internal marshaller, and the Guarded code-metadata flag), with an
// activation epoch of 0 so the guardian is active. TEST ONLY.
func ClaudeS1GuardAccount(pcf *processComponentsFactory, account interface {
	SaveKeyValue(key []byte, value []byte) error
	SetCodeMetadata(codeMetadata []byte)
}, guardian []byte) error {
	raw, err := pcf.coreData.InternalMarshalizer().Marshal(&guardians.Guardians{Slice: []*guardians.Guardian{
		{Address: guardian, ActivationEpoch: 0, ServiceUID: []byte("S1")}}})
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.GuardiansKeyIdentifier), raw); err != nil {
		return err
	}
	account.SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
	return nil
}
