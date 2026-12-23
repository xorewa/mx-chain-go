package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
)

// nativeRegistrationAppliedSource is the service-owned native acquisition,
// not an external request or a substitute for the canonical verifier.
type nativeRegistrationAppliedSource struct {
	hash, root, value       []byte
	nonce                   uint64
	accountProof, dataProof [][]byte
}

type registrationSourceOwner interface {
	authorizeMeta() error
	readCurrent(context.Context, uint32, []byte, int) (nativeRegistrationAppliedSource, error)
}

// registrationRetainedSourceOwner is the receiving-side contract for the
// owning shard's independently selected first settled LEG. It is an internal
// source interface, not a wire format or an endpoint. The live producer must
// bind the native SelectRetained owner and acquire the exact selected root.
// Without that binding, current data cannot establish the original source.
type registrationRetainedSourceOwner interface {
	readFirstRetained(context.Context, uint32, []byte, []byte, []byte, int) (RegistrationAckShardTarget, nativeRegistrationAppliedSource, error)
}

func (s *RegistrationAckWitnessService) firstRegistrationSource(ctx context.Context, token []byte, selected selectedRegistrationAck) (nativeRegistrationAppliedSource, error) {
	if s == nil || s.source == nil || s.host == nil || s.selection == nil || s.selection.owner == nil || ctx == nil || ctx.Err() != nil {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	source, ok := s.source.(registrationRetainedSourceOwner)
	if !ok {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	target, actual, err := source.readFirstRetained(ctx, selected.target.Shard, token, selected.target.EffectID, selected.key, s.host.args.EvidenceBytes)
	size := s.selection.owner.args.Hasher.Size()
	if err != nil || ctx.Err() != nil || target.Shard != selected.target.Shard ||
		!bytes.Equal(target.EffectID, selected.target.EffectID) || target.FinalNonce == 0 ||
		len(target.FinalHash) != size || len(target.FinalRoot) != size ||
		target.FinalNonce != actual.nonce || !bytes.Equal(target.FinalHash, actual.hash) ||
		!bytes.Equal(target.FinalRoot, actual.root) || !bytes.Equal(actual.value, selected.expected) {
		return nativeRegistrationAppliedSource{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if _, err = s.verifyRegistrationSourceItem(selected, actual); err != nil {
		return nativeRegistrationAppliedSource{}, err
	}
	return actual, nil
}

func sameRegistrationSourceCoordinates(a, b nativeRegistrationAppliedSource) bool {
	return a.nonce == b.nonce && bytes.Equal(a.hash, b.hash) && bytes.Equal(a.root, b.root)
}

// RegistrationAckWitnessService is a private read-only owner. It takes only
// the existing open registration's token, effect and leg, never proof bytes,
// roots, headers, applied values, addresses, keys or caller-selected endpoints.
// The current authenticated meta observer is the only production owner.
type RegistrationAckWitnessService struct {
	selection       *RegistrationAckSelection
	host            *ConvergenceHost
	source          registrationSourceOwner
	retention       RegistrationAckRetentionSource
	anchorRetention RegistrationAckAnchorRetentionSource
	retentionMu     sync.Mutex
	producer        *registrationAckNativeProducer
}

// NewRegistrationAckWitnessService installs no endpoint. The local native
// acquisition is derived from the original admitted observer's startup path;
// missing private operator authority makes every read unavailable.
func NewRegistrationAckWitnessService(selection *RegistrationAckSelection, host *ConvergenceHost, startupDatabase string) (*RegistrationAckWitnessService, error) {
	if selection == nil || host == nil || host.link == nil || selection.owner == nil ||
		host.args.Block != selection.owner || host.link.window != selection.owner.metaLink ||
		host.args.Reader == nil || host.evidence == nil || filepath.Base(filepath.Dir(filepath.Dir(startupDatabase))) != "observer3" {
		return nil, ErrRegistrationAckUnavailable
	}
	retention, ok := selection.owner.args.Source.(RegistrationAckRetentionSource)
	if !ok || retention == nil {
		return nil, ErrRegistrationAckUnavailable
	}
	anchorRetention, ok := selection.owner.args.Source.(RegistrationAckAnchorRetentionSource)
	if !ok || anchorRetention == nil {
		return nil, ErrRegistrationAckUnavailable
	}
	source, err := newRegistrationLocalSource(startupDatabase)
	if err != nil {
		return nil, err
	}
	return &RegistrationAckWitnessService{selection: selection, host: host, source: source, retention: retention, anchorRetention: anchorRetention}, nil
}

// acquire is an in-process native owner operation. It is not a serializer
// endpoint or an ACK. Evidence is issued only after the original R1 verifier
// authenticates the actual locally acquired item relative to a native current
// committed metachain root. The original transaction owner re-verifies it
// against its own actual executing B, with unchanged currentness and gating.
func (s *RegistrationAckWitnessService) acquire(ctx context.Context, token, effect []byte, leg uint32) ([]byte, error) {
	if s == nil || s.source == nil || s.selection == nil || s.host == nil || s.retention == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrRegistrationAckUnavailable
	}
	if err := s.source.authorizeMeta(); err != nil {
		return nil, err
	}
	// Cold reopen or an earlier unavailable settlement observation can be
	// reconciled through the same actual final owner before another read.
	if err := s.ReconcileRegistrationAckRetention(); err != nil {
		return nil, err
	}
	selected, err := s.selection.selectRegisteredOwned(token, effect, leg)
	if err != nil {
		return nil, err
	}
	w, err := s.captureSelectedRegistrationAck(ctx, token, selected, false)
	if err != nil {
		return nil, err
	}
	return encodeConvergenceEvidence(s.host.evidence, w)
}

// captureSelectedRegistrationAck is shared by the native proactive retention
// producer and the original private acquisition. Neither supplies proof data.
func (s *RegistrationAckWitnessService) captureSelectedRegistrationAck(ctx context.Context, token []byte, selected selectedRegistrationAck, creation bool) (canonicalResultWitness, error) {
	if s == nil || s.source == nil || s.selection == nil || s.host == nil || s.retention == nil || ctx == nil || ctx.Err() != nil {
		return canonicalResultWitness{}, ErrRegistrationAckUnavailable
	}
	actual, err := s.source.readCurrent(ctx, selected.target.Shard, selected.key, s.host.args.EvidenceBytes)
	if err != nil {
		return canonicalResultWitness{}, err
	}
	if !bytes.Equal(actual.value, selected.expected) {
		return canonicalResultWitness{}, ErrRegistrationAckUnavailable
	}
	// Current applicability and original settlement are separate facts.
	// The independently selected first source is mandatory. When its
	// coordinates differ, authenticate the current item before changing
	// to the original source; when they agree the original R1 read still
	// verifies the current source's own path.
	first, err := s.firstRegistrationSource(ctx, token, selected)
	if err != nil {
		return canonicalResultWitness{}, err
	}
	// Once the exact LEG has a retained origin, a newer current source
	// cannot replace it even if the newer root independently satisfies R1.
	// The live item must still verify before reading the old exact origin.
	useRetained, err := s.registrationOriginAlreadyHeld(token, selected, actual.hash)
	if err != nil {
		return canonicalResultWitness{}, err
	}
	var w canonicalResultWitness
	if useRetained {
		if _, err = s.verifyRegistrationSourceItem(selected, actual); err != nil {
			return canonicalResultWitness{}, err
		}
		w, actual, err = s.acquireRetainedRegistrationSource(token, selected)
		if err != nil {
			return canonicalResultWitness{}, err
		}
	} else {
		if !sameRegistrationSourceCoordinates(actual, first) {
			if _, err = s.verifyRegistrationSourceItem(selected, actual); err != nil {
				return canonicalResultWitness{}, err
			}
			actual = first
		}
		w, err = s.acquireNativeWitness(selected, actual)
	}
	if err != nil {
		if creation {
			// The approved early capture is retention only. Even success
			// cannot change the original R1 refusal into evidence.
			_ = s.captureRegistrationSource(ctx, token, selected, actual)
			return canonicalResultWitness{}, err
		}
		if !deterministicCause(err) {
			return canonicalResultWitness{}, err
		}
		// The retained origin cannot substitute for the current authenticated
		// source item. Independently verify the live trie path first, then
		// require the original R1 route for the exact retained origin.
		if _, currentErr := s.verifyRegistrationSourceItem(selected, actual); currentErr != nil {
			return canonicalResultWitness{}, currentErr
		}
		w, actual, err = s.acquireRetainedRegistrationSource(token, selected)
		if err != nil {
			return canonicalResultWitness{}, err
		}
	}
	// A retained local record is usable only when it is the same independently
	// selected first source; an earlier cache entry cannot select a new origin.
	if !sameRegistrationSourceCoordinates(actual, first) {
		return canonicalResultWitness{}, ErrRegistrationAckUnavailable
	}
	// The existing native account proof reader owns a dedicated per-read
	// cache. The service uses a separate instance so consensus execution's
	// reader/cache is never touched by an ordinary private observation.
	old := s.host.args.Reader
	accounts, err := s.newRegistrationProofReader()
	if err != nil {
		return canonicalResultWitness{}, err
	}
	reader, err := newCanonicalResultReader(accounts, old.validator, old.proofs, old.integrity, old.exclusions)
	if err != nil {
		return canonicalResultWitness{}, err
	}
	reader.activation = old.activation
	window := &committedMetaLinkWindow{window: s.selection.owner.metaLink, account: selected.account}
	value, err := reader.readR1Item(selected.target.MetaHash, core.MetachainShardId, selected.target.Shard, actual.hash, selected.key, w,
		canonicalR1Inputs{limit: s.host.args.EvidenceBytes, window: window, shards: s.host.link.shards,
			sizes: s.host.link.sizes, requireActivation: true})
	if err != nil || !bytes.Equal(value, selected.expected) {
		if creation {
			_ = s.captureRegistrationSource(ctx, token, selected, actual)
		}
		return canonicalResultWitness{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	// The selected open leg must still be current and the role must still be
	// the same actual private owner. No prior observation has replay credit.
	current, err := s.selection.selectRegisteredOwned(token, selected.target.EffectID, selected.target.Leg)
	if err != nil || !bytes.Equal(current.target.MetaHash, selected.target.MetaHash) ||
		!bytes.Equal(current.target.MetaRoot, selected.target.MetaRoot) || !bytes.Equal(current.expected, selected.expected) || ctx.Err() != nil {
		return canonicalResultWitness{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if err = s.source.authorizeMeta(); err != nil {
		return canonicalResultWitness{}, err
	}
	if err = s.retainSelectionWithMode(token, selected, actual, w, creation); err != nil {
		return canonicalResultWitness{}, err
	}
	current, err = s.selection.selectRegisteredOwned(token, selected.target.EffectID, selected.target.Leg)
	if err != nil || !bytes.Equal(current.target.MetaHash, selected.target.MetaHash) ||
		!bytes.Equal(current.target.MetaRoot, selected.target.MetaRoot) || !bytes.Equal(current.expected, selected.expected) ||
		ctx.Err() != nil {
		return canonicalResultWitness{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if err = s.source.authorizeMeta(); err != nil {
		return canonicalResultWitness{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return w, nil
}

// ownedHeader reads the exact native source header and checks its bytes against
// the source's native committed identity before handing it to the original
// verifier. It cannot be supplied by the private service caller.
func registrationAckOwnedReadFault(kind string, err error) error {
	if vm.ClassOfDRWAError(err) != vm.DRWADeterministic {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return vm.DRWALocalRecordFault(kind, ErrRegistrationAckUnavailable, err)
}

func (s *RegistrationAckWitnessService) ownedHeader(shard uint32, hash []byte) (data.HeaderHandler, []byte, error) {
	owner := s.selection.owner
	h, err := owner.args.Source.Header(shard, hash)
	if err != nil {
		return nil, nil, registrationAckOwnedReadFault("registration ACK owned header", err)
	}
	if check.IfNil(h) || !h.IsHeaderV3() || h.GetShardID() != shard {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	raw, err := owner.args.Marshaller.Marshal(h)
	if err != nil || !bytes.Equal(owner.args.Hasher.Compute(string(raw)), hash) {
		return nil, nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return h, raw, nil
}

func (s *RegistrationAckWitnessService) ownedProof(shard uint32, hash []byte) ([]byte, error) {
	owner := s.selection.owner
	p, err := owner.args.Source.Proof(shard, hash)
	if err != nil {
		return nil, registrationAckOwnedReadFault("registration ACK owned proof", err)
	}
	if check.IfNil(p) {
		return nil, ErrRegistrationAckUnavailable
	}
	return owner.args.Marshaller.Marshal(p)
}

func (s *RegistrationAckWitnessService) retainedMeta(selected selectedRegistrationAck, nonce uint64) (*block.MetaBlockV3, []byte, []byte, error) {
	window := s.selection.owner.metaLink
	raw, err := window.load(selected.account, nonce)
	if err != nil || len(raw) != 8+window.hashBytes || binary.BigEndian.Uint64(raw) != nonce {
		return nil, nil, nil, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	h, encoded, err := s.ownedHeader(core.MetachainShardId, raw[8:])
	if err != nil {
		return nil, nil, nil, err
	}
	m, ok := h.(*block.MetaBlockV3)
	if !ok || m.GetNonce() != nonce {
		return nil, nil, nil, ErrRegistrationAckUnavailable
	}
	proof, err := s.ownedProof(core.MetachainShardId, raw[8:])
	return m, encoded, proof, err
}

// acquireNativeWitness selects only actual retained native M projection and
// the corresponding H/S from the native source. It never accepts witness
// fields from the requester; the original reader authenticates all bytes.
func (s *RegistrationAckWitnessService) acquireNativeWitness(selected selectedRegistrationAck, actual nativeRegistrationAppliedSource) (canonicalResultWitness, error) {
	return s.acquireNativeWitnessWithSource(selected, actual, nil)
}

// The optional retained source reader is private and accepts only an actual
// result root reached through the existing native H/S projection. Current
// source operation still requires exact equality to the live source root.
func (s *RegistrationAckWitnessService) acquireNativeWitnessWithSource(selected selectedRegistrationAck, actual nativeRegistrationAppliedSource, retained func([]byte) (nativeRegistrationAppliedSource, error)) (canonicalResultWitness, error) {
	var w canonicalResultWitness
	target := selected.target
	_, bRaw, err := s.ownedHeader(core.MetachainShardId, target.MetaHash)
	if err != nil {
		return w, err
	}
	executed, executedRaw, err := s.ownedHeader(target.Shard, actual.hash)
	if err != nil || executed.GetNonce() != actual.nonce {
		return w, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	window := s.selection.owner.metaLink
	if target.MetaNonce < 4 || window.entries < 3 {
		return w, ErrRegistrationAckUnavailable
	}
	minNonce := uint64(1)
	if target.MetaNonce > window.entries {
		minNonce = target.MetaNonce - window.entries
	}
	// A current R1 proof requires the actual native positive reconciliation
	// sequence; no invented depth or alternate ancestry.
	for nonce := target.MetaNonce - 3; nonce >= minNonce; nonce-- {
		m, mRaw, mProof, readErr := s.retainedMeta(selected, nonce)
		if readErr != nil {
			return w, readErr
		}
		for _, proposal := range m.ShardInfoProposal {
			if proposal.ShardID != target.Shard {
				continue
			}
			carrying, carryingRaw, readErr := s.ownedHeader(target.Shard, proposal.HeaderHash)
			if readErr != nil {
				return w, readErr
			}
			if !s.host.args.Reader.projection(m, carrying, executed, proposal.HeaderHash, actual.hash) {
				continue
			}
			// S's complete native execution-result root must be carried by H.
			// The original reader verifies the exact result again below.
			var rootMatches bool
			for _, result := range carrying.GetExecutionResultsHandlers() {
				if check.IfNil(result) || !bytes.Equal(result.GetHeaderHash(), actual.hash) || result.GetHeaderNonce() != actual.nonce {
					continue
				}
				if retained != nil {
					recovered, recoverErr := retained(result.GetRootHash())
					if recoverErr != nil {
						if vm.ClassOfDRWAError(recoverErr) != vm.DRWADeterministic {
							return w, keepNodeLocalFault(recoverErr, ErrRegistrationAckUnavailable)
						}
						continue
					}
					if !bytes.Equal(recovered.hash, actual.hash) || recovered.nonce != actual.nonce {
						continue
					}
					actual = recovered
				}
				if bytes.Equal(result.GetRootHash(), actual.root) {
					rootMatches = true
					break
				}
			}
			if !rootMatches {
				continue
			}
			hProof, readErr := s.ownedProof(target.Shard, proposal.HeaderHash)
			if readErr != nil {
				return w, readErr
			}
			w.Consumer = bRaw
			w.Account = AccountItemWitness{ExecutedHeader: executedRaw, Header: carryingRaw, AccountProof: actual.accountProof, DataProof: actual.dataProof}
			w.HeaderProof = hProof
			w.MetaHeaders = [][]byte{mRaw}
			w.MetaProofs = [][]byte{mProof}
			for step := uint64(1); step <= 2; step++ {
				_, raw, proof, readErr := s.retainedMeta(selected, nonce+step)
				if readErr != nil {
					return canonicalResultWitness{}, readErr
				}
				w.MetaHeaders = append(w.MetaHeaders, raw)
				w.MetaProofs = append(w.MetaProofs, proof)
			}
			return w, nil
		}
		if nonce == minNonce {
			break
		}
	}
	return w, ErrRegistrationAckUnavailable
}
