package drwa

import (
	"bytes"
	"context"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/parsers"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
)

// NewNativeSupplyPositionLocator scans the complete native system-account data
// trie at an SP2-22 retained checkpoint. The retained callback must be the
// authenticated SP2-22 owner, not a caller-selected list. A failed or capped
// traversal never returns a partial inventory. maxBytes caps scan input as
// well as the protected-child verification budget at its consumer.
func NewNativeSupplyPositionLocator(main common.Trie, marshaller marshal.Marshalizer, hasher hashing.Hasher,
	epochs common.EnableEpochsHandler, retained func() ([]common.RootHashHolder, error),
	maxRecordBytes, maxAmountBytes, maxLocators, maxCheckpoints int, maxBytes uint64) (func(common.RootHashHolder) ([]state.ProtectedChildLocator, error), error) {
	if check.IfNil(main) || check.IfNil(marshaller) || check.IfNil(hasher) || check.IfNil(epochs) ||
		retained == nil || maxLocators <= 0 || maxCheckpoints <= 0 || maxBytes == 0 {
		return nil, errSupplyPositionRecord
	}
	records, err := newRootLeafRecords(&registrationRecords{marshaller: marshaller, hasher: hasher, maxBytes: maxRecordBytes}, maxAmountBytes)
	if err != nil {
		return nil, err
	}
	parser, err := parsers.NewDataTrieLeafParser(core.SystemAccountAddress, marshaller, epochs)
	if err != nil {
		return nil, err
	}
	return func(checkpoint common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
		if check.IfNil(checkpoint) {
			return nil, errSupplyPositionRecord
		}
		checkpointRoot := bytes.Clone(checkpoint.GetRootHash())
		checkpointEpoch := checkpoint.GetEpoch()
		if len(checkpointRoot) != hasher.Size() || (!checkpointEpoch.HasValue && checkpointEpoch.Value != 0) {
			return nil, errSupplyPositionRecord
		}
		members, err := retained()
		if err != nil || len(members) == 0 || len(members) > maxCheckpoints {
			return nil, errSupplyPositionRecord
		}
		member := false
		type membershipKey struct {
			root  string
			epoch uint32
			has   bool
		}
		seen := make(map[membershipKey]struct{}, len(members))
		for _, held := range members {
			if check.IfNil(held) {
				return nil, errSupplyPositionRecord
			}
			heldRoot := bytes.Clone(held.GetRootHash())
			heldEpoch := held.GetEpoch()
			if len(heldRoot) != hasher.Size() || (!heldEpoch.HasValue && heldEpoch.Value != 0) {
				return nil, errSupplyPositionRecord
			}
			identity := membershipKey{string(heldRoot), heldEpoch.Value, heldEpoch.HasValue}
			if _, duplicate := seen[identity]; duplicate {
				return nil, errSupplyPositionRecord
			}
			seen[identity] = struct{}{}
			if bytes.Equal(heldRoot, checkpointRoot) && heldEpoch == checkpointEpoch {
				member = true
			}
		}
		if !member {
			return nil, errSupplyPositionRecord
		}
		view, err := main.Recreate(holders.NewRootHashHolder(checkpointRoot, checkpointEpoch))
		if err != nil {
			return nil, keepNodeLocalFault(err, errSupplyPositionRecord)
		} else if check.IfNil(view) {
			return nil, errSupplyPositionRecord
		}
		root, err := view.RootHash()
		if err != nil {
			return nil, keepNodeLocalFault(err, errSupplyPositionRecord)
		} else if !bytes.Equal(root, checkpointRoot) {
			return nil, errSupplyPositionRecord
		}
		accountRaw, _, err := view.Get(core.SystemAccountAddress)
		if err != nil {
			return nil, err
		}
		if len(accountRaw) == 0 {
			return nil, nil
		}
		account := &accounts.UserAccountData{}
		if err = marshaller.Unmarshal(account, accountRaw); err != nil ||
			!bytes.Equal(account.Address, core.SystemAccountAddress) ||
			len(account.RootHash) != hasher.Size() && !common.IsEmptyTrie(account.RootHash) {
			return nil, errSupplyPositionRecord
		}
		if common.IsEmptyTrie(account.RootHash) {
			return nil, nil
		}
		dataTrie, err := view.Recreate(holders.NewDefaultRootHashesHolder(account.RootHash))
		if err != nil {
			return nil, keepNodeLocalFault(err, errSupplyPositionRecord)
		} else if check.IfNil(dataTrie) {
			return nil, errSupplyPositionRecord
		}
		dataRoot, err := dataTrie.RootHash()
		if err != nil {
			return nil, keepNodeLocalFault(err, errSupplyPositionRecord)
		} else if !bytes.Equal(dataRoot, account.RootHash) {
			return nil, errSupplyPositionRecord
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder), ErrChan: errChan.NewErrChanWrapper()}
		if err = dataTrie.GetAllLeavesOnChannel(channels, ctx, account.RootHash, keyBuilder.NewKeyBuilder(), parser); err != nil {
			return nil, err
		}
		var used uint64
		locators := make([]state.ProtectedChildLocator, 0)
		refused := false
		for leaf := range channels.LeavesChan {
			if refused {
				continue
			}
			if leaf == nil || uint64(len(leaf.Key())) > maxBytes-used {
				refused = true
				cancel()
				continue
			}
			used += uint64(len(leaf.Key()))
			if uint64(len(leaf.Value())) > maxBytes-used {
				refused = true
				cancel()
				continue
			}
			used += uint64(len(leaf.Value()))
			key, raw := leaf.Key(), leaf.Value()
			var child bool
			switch {
			case bytes.HasPrefix(key, []byte(supplyStatePrefix)):
				s, e := records.decodeSupplyRecord(raw)
				if e != nil || !records.matchOuterIdentity(key[len(supplyStatePrefix):], s.token) {
					refused = true
					cancel()
					continue
				}
				child = s.family != core.Fungible
			case bytes.HasPrefix(key, []byte(positionTrackingPrefix)):
				p, e := records.decodePositionRecord(raw)
				if e != nil || !records.matchOuterIdentity(key[len(positionTrackingPrefix):], p.token) {
					refused = true
					cancel()
					continue
				}
				child = true
			default:
				continue
			}
			if child {
				if len(locators) == maxLocators {
					refused = true
					cancel()
					continue
				}
				locators = append(locators, state.ProtectedChildLocator{Address: bytes.Clone(core.SystemAccountAddress),
					Key: bytes.Clone(key), Record: bytes.Clone(raw)})
			}
		}
		if refused || channels.ErrChan.ReadFromChanNonBlocking() != nil {
			return nil, errSupplyPositionRecord
		}
		sort.Slice(locators, func(i, j int) bool { return bytes.Compare(locators[i].Key, locators[j].Key) < 0 })
		return locators, nil
	}, nil
}
