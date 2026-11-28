package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
)

// ErrSupplyOrigin refuses a supply-origin read or replacement that is not the
// exact same-shard replacement of the recorded origin.
var ErrSupplyOrigin = errors.New("invalid DRWA supply-origin replacement")

// ArgsSupplyOriginOwner holds the native dependencies of the shard's
// supply-origin owner. Accounts is the shard's account store, whose protected
// child decoder is the supply and position record decoder
// (NewSupplyPositionRootDecoder). AmountBytes is the admitted amount width of
// the supply records. No value has a default.
type ArgsSupplyOriginOwner struct {
	Accounts    *state.AccountsDB
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Shard       uint32
	ShardOf     func(address []byte) uint32
	RecordBytes int
	AmountBytes int
}

// SupplyOriginOwner reads the token's supply record on its supply-origin
// shard and replaces the origin address a creator replacement moves (Part A
// E.13.3, "Accounting and replay continuity"; 4.6: "The supply-origin EOA may
// rotate within that shard … but SupplyState itself never migrates
// cross-shard"). It is the AdminEffectSupplyOrigin of the creator-transfer
// leg.
type SupplyOriginOwner struct {
	args    ArgsSupplyOriginOwner
	records *rootLeafRecords
}

// NewSupplyOriginOwner creates the owner. It reads no state.
func NewSupplyOriginOwner(args ArgsSupplyOriginOwner) (*SupplyOriginOwner, error) {
	if args.Accounts == nil || args.ShardOf == nil || args.Shard == core.MetachainShardId {
		return nil, ErrSupplyOrigin
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	records, err := newRootLeafRecords(codec, args.AmountBytes)
	if err != nil {
		return nil, err
	}
	return &SupplyOriginOwner{args: args, records: records}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (o *SupplyOriginOwner) IsInterfaceNil() bool { return o == nil }

func (o *SupplyOriginOwner) read(tokenID []byte) (key, raw []byte, record *initializedSupplyState, err error) {
	if key, err = o.records.outerKey(supplyStatePrefix, tokenID); err != nil {
		return nil, nil, nil, err
	}
	account, err := o.records.codec.state.systemAccount()
	if err != nil {
		return nil, nil, nil, err
	}
	if raw, _, err = account.RetrieveValue(key); err != nil {
		return nil, nil, nil, err
	}
	if len(raw) == 0 {
		// No supply record: this is not the token's supply-origin shard.
		return nil, nil, nil, ErrSupplyOrigin
	}
	if record, err = o.records.decodeSupplyRecord(raw); err != nil {
		return nil, nil, nil, err
	}
	if !bytes.Equal(record.token, tokenID) || record.originShard != o.args.Shard {
		return nil, nil, nil, ErrSupplyOrigin
	}
	return key, bytes.Clone(raw), record, nil
}

// SupplyOriginRecord returns the key and the exact bytes of the supply record
// this shard holds for the token.
func (o *SupplyOriginOwner) SupplyOriginRecord(tokenID []byte) (key, record []byte, err error) {
	key, record, _, err = o.read(tokenID)
	return key, record, err
}

// ReplaceSupplyOrigin writes the record with successor as its origin, in the
// journal in execution. The recorded origin must be current; both addresses
// are of this shard; the family is one that has a creator. The origin shard,
// cumulative_issued, live_supply, the nonce supply root with every leaf under
// it and next_supply_nonce are written back exactly as they were read.
func (o *SupplyOriginOwner) ReplaceSupplyOrigin(tokenID, current, successor []byte) error {
	key, raw, record, err := o.read(tokenID)
	if err != nil {
		return err
	}
	// The leaf key of nonce one exists exactly for the families that have a
	// creator: a fungible record is refused here.
	leaf, keyErr := o.records.nonceKey(tokenID, record.family, 1)
	if !bytes.Equal(record.origin, current) || len(successor) != len(core.SystemAccountAddress) ||
		bytes.Equal(successor, current) || keyErr != nil ||
		o.args.ShardOf(bytes.Clone(current)) != o.args.Shard || o.args.ShardOf(bytes.Clone(successor)) != o.args.Shard {
		return ErrSupplyOrigin
	}
	next := *record
	next.origin = bytes.Clone(successor)
	// The record owns a protected child (the nonce supply leaves). It is
	// rewritten through the child's own staging with one leaf read and written
	// back unchanged. The store itself refuses a successor record whose child
	// root is not the root of the child as staged, so the unchanged root in
	// the new record is verified by the store, not assumed here.
	_, err = o.args.Accounts.StageDerivedProtectedChildTrie(core.SystemAccountAddress, key, raw, [][]byte{leaf},
		func(previous []core.TrieData) ([]core.TrieData, error) { return previous, nil },
		func([]byte) ([]byte, error) { return o.records.encodeSupplyRecord(&next) })
	return err
}
