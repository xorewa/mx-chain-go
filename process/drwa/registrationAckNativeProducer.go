package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// registrationAckNativeLeg is derived from the original native registration
// index and the exact finalized readiness/open-effect owners. It is not an
// externally supplied target, proof, or admission result.
type registrationAckNativeLeg struct {
	token, effect, metaHash, metaRoot []byte
	leg                               uint32
}

// nativeRegistrationLegs reconstructs the producer's work after restart from
// the native registration writer's own bounded ordinal index. No new index,
// arbitrary trie scan, user token, or provisional state is accepted.
func (s *RegistrationAckSelection) nativeRegistrationLegs(ctx context.Context, maxEver uint64) ([]registrationAckNativeLeg, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || maxEver == 0 {
		return nil, ErrRegistrationAckUnavailable
	}
	size := s.readiness.codec.hasher.Size()
	before, err := registrationAckCommittedSnapshot(s.owner, s.final, size)
	if err != nil {
		return nil, err
	}
	raw, info, err := s.repository.GetAccountWithBlockInfo(bytes.Clone(core.SystemAccountAddress), api.AccountQueryOptions{OnFinalBlock: true})
	if err != nil || !before.Equal(info) {
		return nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	account, ok := raw.(state.UserAccountHandler)
	if !ok || check.IfNil(account) || !bytes.Equal(account.AddressBytes(), core.SystemAccountAddress) {
		return nil, ErrRegistrationAckUnavailable
	}
	limit, _, err := account.RetrieveValue([]byte(maxEverTokensKey))
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	} else if len(limit) != 8 || binary.BigEndian.Uint64(limit) != maxEver {
		return nil, ErrRegistrationAckUnavailable
	}
	count, err := registrationCount(account)
	if err != nil || count > maxEver {
		return nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	var pending []registrationAckNativeLeg
	seen := make(map[string]struct{})
	for ordinal := uint64(0); ordinal < count; ordinal++ {
		if ctx.Err() != nil {
			return nil, ErrRegistrationAckUnavailable
		}
		token, _, e := account.RetrieveValue(registryEntryKey(ordinal))
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
		} else if !vmcommon.ValidateToken(token) {
			return nil, ErrRegistrationAckUnavailable
		}
		if _, duplicate := seen[string(token)]; duplicate {
			return nil, ErrRegistrationAckUnavailable
		}
		seen[string(token)] = struct{}{}
		marker, _, e := account.RetrieveValue(append([]byte(registryMemberKeyPrefix), token...))
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
		} else if !bytes.Equal(marker, []byte{1}) {
			return nil, ErrRegistrationAckUnavailable
		}
		record, e := s.readiness.loadAccount(account, token)
		if e != nil {
			return nil, e
		}
		if record == nil {
			continue
		} // registered, but readiness has not been opened
		if record.shards == 0 || record.shards != s.readiness.args.Shards || (len(record.typeEffect) != 0 && bytes.Equal(record.typeEffect, record.unsetEffect)) {
			return nil, ErrRegistrationAckUnavailable
		}
		for _, effect := range [][]byte{record.typeEffect, record.unsetEffect} {
			if len(effect) == 0 {
				continue
			}
			_, open, _, e := s.readiness.args.Effects.loadAccount(account, effect)
			if e != nil {
				return nil, e
			}
			if open == nil {
				continue
			} // no capture, never authorizes release
			if !bytes.Equal(open.TokenID, token) || !bytes.Equal(open.TokenType, record.family) || open.Epoch != registrationGenesisEpoch || open.Legs != record.shards {
				return nil, ErrRegistrationAckUnavailable
			}
			for leg := uint32(0); leg < open.Legs; leg++ {
				if open.HasAcknowledged(leg) {
					continue
				}
				pending = append(pending, registrationAckNativeLeg{token: bytes.Clone(token), effect: bytes.Clone(effect), leg: leg, metaHash: bytes.Clone(before.GetHash()), metaRoot: bytes.Clone(before.GetRootHash())})
			}
		}
	}
	after, err := registrationAckSnapshot(s.final, size)
	if err != nil || !before.Equal(after) || ctx.Err() != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	return pending, nil
}

// registrationAckNativeProducer is lifecycle-owned local scheduling only.
// It retains no evidence in memory across restart; the native index and the
// existing synchronous retention journal are the authoritative restart state.
type registrationAckNativeProducer struct {
	maxEver uint64
	wake    chan struct{}
	mu      sync.Mutex
	active  context.CancelFunc
}

// BindNativeRegistrationRetention binds the existing admitted registry cap,
// not a new limit. The actual final native parameter is compared on each scan.
func (s *RegistrationAckWitnessService) BindNativeRegistrationRetention(maxEver uint64) error {
	if s == nil || s.producer != nil || maxEver == 0 {
		return ErrRegistrationAckUnavailable
	}
	s.producer = &registrationAckNativeProducer{maxEver: maxEver, wake: make(chan struct{}, 1)}
	return nil
}

// NotifyNativeRegistrationSettlement is called only by the native finalized
// metachain owner after its original retention reconciliation. It does not
// perform network I/O or block native settlement. A new finalized tuple
// cancels the previous local acquisition; no independent clock is introduced.
func (s *RegistrationAckWitnessService) NotifyNativeRegistrationSettlement() {
	if s == nil || s.producer == nil {
		return
	}
	p := s.producer
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil {
		p.active()
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (s *RegistrationAckWitnessService) runNativeRegistrationProducer(ctx context.Context) {
	p := s.producer
	if p == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
			p.mu.Lock()
			work, cancel := context.WithCancel(ctx)
			p.active = cancel
			p.mu.Unlock()
			_ = s.captureNativeRegistrationLeg(work)
			cancel()
			p.mu.Lock()
			p.active = nil
			p.mu.Unlock()
		}
	}
}

// captureNativeRegistrationLeg selects currently applied LEGs using
// the original R1 verified native source. The journal remains bounded and
// existing references are never displaced. A private request may still use
// the original route independently, with all of its existing checks.
func (s *RegistrationAckWitnessService) captureNativeRegistrationLeg(ctx context.Context) error {
	if s == nil || s.producer == nil || ctx == nil || ctx.Err() != nil || s.source == nil || s.selection == nil || s.host == nil || s.retention == nil {
		return ErrRegistrationAckUnavailable
	}
	if err := s.source.authorizeMeta(); err != nil {
		return err
	}
	if err := s.ReconcileRegistrationAckRetention(); err != nil {
		return err
	}
	refs, err := s.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	pending, err := s.selection.nativeRegistrationLegs(ctx, s.producer.maxEver)
	if err != nil {
		return err
	}
	missing := false
	for _, leg := range pending {
		if ctx.Err() != nil || s.source.authorizeMeta() != nil {
			return ErrRegistrationAckUnavailable
		}
		var existing *RegistrationAckReferenceSnapshot
		for i := range refs {
			ref := &refs[i]
			if bytes.Equal(ref.Token, leg.token) && bytes.Equal(ref.Effect, leg.effect) && ref.Leg == leg.leg && ref.Shard == leg.leg {
				existing = ref
				break
			}
		}
		if existing != nil {
			if _, supported := s.retention.(RegistrationAckSourceRetention); !supported {
				continue
			}
		}
		selected, e := s.selection.selectRegisteredOwned(leg.token, leg.effect, leg.leg)
		if e != nil || !bytes.Equal(selected.target.MetaHash, leg.metaHash) || !bytes.Equal(selected.target.MetaRoot, leg.metaRoot) {
			return keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
		}
		if existing != nil {
			if e = s.captureRegistrationProjectedLinks(ctx, leg.token, selected, *existing); e != nil {
				missing = true
			}
			continue
		}
		// No serialization or operator response is produced by the proactive
		// creation owner. Source availability alone has no admission credit.
		if _, e = s.captureSelectedRegistrationAck(ctx, leg.token, selected, true); e != nil {
			missing = true
		}
	}
	if missing {
		return ErrRegistrationAckUnavailable
	}
	return nil
}
