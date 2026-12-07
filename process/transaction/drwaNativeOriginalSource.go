package transaction

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
)

// NativeOriginalSourceFacts are detached observations of the exact native
// original after the existing local source validation. They are data, NOT an
// authorization capability, an accounting receipt or canonical finality proof.
// The actual source effect owner alone can commit them with its native effect.
type NativeOriginalSourceFacts struct {
	OriginalHash, Sender, Guardian, Relayer, FeePayer []byte
	SourceShard                                       uint32
	Guarded, Relayed                                  bool
}

// NativeOriginalSourceAuthorization has no public accepting constructor. It
// is attached only by the original shard transaction owner after its native
// guardian/account and (where applicable) V3 relay checks. Generic signature
// authentication and destination execution never establish this observation.
type NativeOriginalSourceAuthorization struct {
	facts      NativeOriginalSourceFacts
	hasher     hashing.Hasher
	marshaller marshal.Marshalizer
}

// NativeSourceAuthorization returns the exact local source observation, or
// nil for a signature-only observation. It is not proof of execution/finality.
func (a *LeaseOriginalAuthentication) NativeSourceAuthorization() *NativeOriginalSourceAuthorization {
	if a == nil || a.nativeSource == nil {
		return nil
	}
	copy := *a.nativeSource
	copy.facts = a.nativeSource.Snapshot()
	return &copy
}

// Snapshot returns a detached copy. Modifying it cannot affect the original
// native observation or turn these data into a finality capability.
func (a *NativeOriginalSourceAuthorization) Snapshot() NativeOriginalSourceFacts {
	if a == nil {
		return NativeOriginalSourceFacts{}
	}
	f := a.facts
	f.OriginalHash, f.Sender, f.Guardian = bytes.Clone(f.OriginalHash), bytes.Clone(f.Sender), bytes.Clone(f.Guardian)
	f.Relayer, f.FeePayer = bytes.Clone(f.Relayer), bytes.Clone(f.FeePayer)
	return f
}

// MatchesOriginal binds the observation to the actual original and owning
// source shard. Recompute the native hash with the retained native providers,
// never accept an independently supplied hash or role assertion.
func (a *NativeOriginalSourceAuthorization) MatchesOriginal(tx *nativeTx.Transaction, sourceShard uint32) bool {
	if a == nil || tx == nil || check.IfNil(a.hasher) || check.IfNil(a.marshaller) {
		return false
	}
	originalHash, err := core.CalculateHash(a.marshaller, a.hasher, tx)
	f := a.facts
	return err == nil && len(f.OriginalHash) > 0 && bytes.Equal(f.OriginalHash, originalHash) && f.SourceShard == sourceShard &&
		bytes.Equal(f.Sender, tx.SndAddr) && bytes.Equal(f.Guardian, tx.GuardianAddr) && bytes.Equal(f.Relayer, tx.RelayerAddr)
}

// bindNativeSource is called only by authenticateDRWANativeOriginal. The
// existing native transaction owner has already checked the local state and
// signatures; this records their exact role classification without charging
// fees, rerunning guardian state or accepting an extra observation provider.
func (a *LeaseOriginalAuthentication) bindNativeSource(tx *nativeTx.Transaction, shard uint32, source NativeValidationSource) error {
	if check.IfNil(source.Converter) || check.IfNil(source.Hasher) || check.IfNil(source.ProtoMarshalizer) {
		return ErrLeaseOriginalSourceIncomplete
	}
	addressBytes := source.Converter.Len()
	if a == nil || tx == nil || a.nativeSource != nil || len(a.hash) == 0 || addressBytes <= 0 || len(tx.SndAddr) != addressBytes ||
		(a.guarded != (len(tx.GuardianAddr) == addressBytes)) || (!a.guarded && len(tx.GuardianAddr) != 0) ||
		(a.relayed != (len(tx.RelayerAddr) == addressBytes)) || (!a.relayed && len(tx.RelayerAddr) != 0) {
		return ErrLeaseOriginalNotAuthenticated
	}
	payer := tx.SndAddr
	if a.relayed {
		payer = tx.RelayerAddr
	}
	a.nativeSource = &NativeOriginalSourceAuthorization{hasher: source.Hasher, marshaller: source.ProtoMarshalizer, facts: NativeOriginalSourceFacts{OriginalHash: bytes.Clone(a.hash), Sender: bytes.Clone(tx.SndAddr), Guardian: bytes.Clone(tx.GuardianAddr), Relayer: bytes.Clone(tx.RelayerAddr), FeePayer: bytes.Clone(payer), SourceShard: shard, Guarded: a.guarded, Relayed: a.relayed}}
	return nil
}
