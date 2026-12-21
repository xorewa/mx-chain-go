package drwa

import (
	"bytes"
	"context"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// R1 admission A-6 and amendment 1 P-8, the startup-check form, SYNTHETIC
// (fresh localnet geneses built with this code): a DRWA holder store holding
// a FINAL holder decision head without its revision-3 holderBinding@ record,
// or a FINAL holder profile head without its holderProfileBinding@ link, was
// not written by this build (every holder decision writes both from the first
// decision on) and is refused before any block executes on it. The check runs
// once per process at the first FinalityImport.BeginBlock: the first point at
// which the storage bootstrapper has restored the executed head and its root
// (the account stores are at the parent's executed root) and nothing of the
// block has executed. It scans the system account's committed leaves at that
// root, never writes, and passes only once.

// ErrHolderStoreWithoutRecord refuses a holder store predating the record.
var ErrHolderStoreWithoutRecord = errors.New("DRWA holder store has a FINAL head without its revision-3 record")

// NodeStopRequester is the installed native retention owner's stop: it logs
// the cause, publishes the degraded status and stops the node (entry 326).
type NodeStopRequester interface {
	RequestDRWANodeStop(cause string, err error)
}

var errHolderStartupScan = errors.New("DRWA holder store startup scan failed")

func (f *FinalityImport) checkHolderStoreAtStartup() error {
	if f.holderStoreChecked || f.holderPrior == nil {
		return nil
	}
	if !f.actualHolderNativeClasses() {
		// The same scope as the promotion preflight (A-3): only the actual
		// native classes write and require the record.
		f.holderStoreChecked = true
		return nil
	}
	err := f.verifyHolderStoreRecords()
	if err == nil {
		f.holderStoreChecked = true
		return nil
	}
	err = errors.Join(vm.DRWAConfigFault("holder store refused at startup (R1 A-6/P-8)"), err)
	if stop, ok := f.args.Source.(NodeStopRequester); ok {
		stop.RequestDRWANodeStop("DRWA holder store was not written by this build: a FINAL holder head lacks its "+
			"revision-3 record (R1 A-6/P-8); the store is refused", err)
	}
	return err
}

// verifyHolderStoreRecords scans the system account's committed leaves once.
func (f *FinalityImport) verifyHolderStoreRecords() error {
	account, err := f.args.Accounts.GetExistingAccount(bytes.Clone(core.SystemAccountAddress))
	if errors.Is(err, state.ErrAccNotFound) {
		return nil // no system account: no holder head
	}
	if err != nil {
		return vm.DRWAStoreFault(errors.Join(errHolderStartupScan, err))
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || !bytes.Equal(user.AddressBytes(), core.SystemAccountAddress) {
		return errHolderStartupScan
	}
	if common.IsEmptyTrie(user.GetRootHash()) {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 64), ErrChan: errChan.NewErrChanWrapper()}
	if err = user.GetAllLeaves(channels, ctx); err != nil {
		return vm.DRWAStoreFault(errors.Join(errHolderStartupScan, err))
	}
	finalPrefix := []byte(pendingFinalPrefix + "final@")
	decisionRecord := []byte(pendingFinalPrefix + holderBindingKind + "@")
	profileLink := []byte(pendingFinalPrefix + holderProfileBindingKind + "@")
	type need struct {
		key        []byte
		commitment []byte
		profile    bool
	}
	var needs []need
	var codec *holderRecordCodec
	records := map[string][]byte{}
	var scanErr error
	for leaf := range channels.LeavesChan {
		if scanErr != nil {
			continue // drain, never abandon the producer
		}
		key, value := leaf.Key(), leaf.Value()
		switch {
		case bytes.HasPrefix(key, decisionRecord), bytes.HasPrefix(key, profileLink):
			records[string(key)] = bytes.Clone(value)
		case bytes.HasPrefix(key, finalPrefix):
			fields, e := f.holderPrior.codec.unframeBatch(true, key[len(finalPrefix):], 1)
			if e != nil {
				scanErr = errors.Join(errHolderStartupScan, e)
				cancel()
				continue
			}
			logical := fields[0]
			decision := bytes.HasPrefix(logical, []byte(HolderDecisionKeyPrefix))
			profile := bytes.HasPrefix(logical, []byte(holderProfileKeyPrefix))
			if !decision && !profile {
				continue // another class's head
			}
			if codec == nil {
				// Built only when a holder head exists: a store without one
				// has nothing to verify.
				if codec, e = newHolderRecordCodec(f.holderPrior.codec, holderSyntheticFieldBytes); e != nil {
					scanErr = e
					cancel()
					continue
				}
			}
			commitment := f.args.Hasher.Compute(string(value))
			var recordKey []byte
			if profile {
				recordKey, e = codec.holderProfileBindingKey(commitment)
			} else {
				recordKey, e = codec.holderBindingKey(commitment)
			}
			if e != nil {
				scanErr = e
				cancel()
				continue
			}
			needs = append(needs, need{key: recordKey, commitment: commitment, profile: profile})
		}
	}
	if scanErr != nil {
		return scanErr
	}
	if err = channels.ErrChan.ReadFromChanNonBlocking(); err != nil {
		return vm.DRWAStoreFault(errors.Join(errHolderStartupScan, err))
	}
	for _, n := range needs {
		raw, present := records[string(n.key)]
		if !present || len(raw) == 0 {
			return ErrHolderStoreWithoutRecord
		}
		var b nativeHolderSuccessBinding
		if n.profile {
			b, err = codec.decodeHolderProfileLink(raw)
		} else {
			b, err = codec.decodeHolderBinding(raw)
		}
		if err != nil {
			return errors.Join(ErrHolderStoreWithoutRecord, err)
		}
		if !n.profile && !bytes.Equal(b.commitment, n.commitment) {
			return ErrHolderStoreWithoutRecord
		}
	}
	return nil
}
