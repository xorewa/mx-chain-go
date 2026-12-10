package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
)

// The native metachain execution predecessor uses the same authenticated
// upstream selection and detached native system-account trie as the shard
// reader. It does not register a new P12 convergence family, plane writer,
// transition identity, application receipt or governance authority.
func newMetaControlPriorReader(args ArgsFinalityImport) *holderPriorReader {
	if args.SelfShardID != core.MetachainShardId {
		return nil
	}
	return newNativeExecutionPriorReader(args, args.MetaControlPriorChain, args.MetaControlPriorFlags)
}

// observePriorMetaControlPlane reads the existing protected metachain plane
// location from the execution parent selected by the original native owner.
// It returns local committed DATA only. In particular initialized genesis
// bytes are not a runtime current-plane decision, a canonical NG transition
// or a per-shard applied receipt. The approved G3 T08/T09 owner must supply
// its independently accepted control proof before any such consumer opens.
func (f *FinalityImport) observePriorMetaControlPlane(header *HeaderTimeContext) (holderPriorObservation, error) {
	if f == nil || f.args.SelfShardID != core.MetachainShardId || f.metaControlPrior == nil {
		return holderPriorObservation{}, ErrFinalityImport
	}
	reader := f.metaControlPrior
	var value []byte
	out, err := reader.withPriorSystemTrie(header, func(tracker state.DataTrieTracker) error {
		held, _, err := tracker.RetrieveValue([]byte(genesisPlaneKey))
		if err != nil {
			return err
		}
		if len(held) == 0 || len(held) > reader.codec.maxBytes {
			return ErrFinalityImport
		}
		value = bytes.Clone(held)
		return nil
	})
	if err != nil {
		return holderPriorObservation{}, err
	}
	out.encoded = value
	out.commitment = bytes.Clone(reader.codec.hasher.Compute(string(value)))
	return out, nil
}

// ArgsMetaControlInitial supplies the classified factory's already pinned
// minimum genesis and retained native deployment identity inputs. It does not
// select a root or qualify complete plane history.
type ArgsMetaControlInitial struct {
	Minimum config.DRWAMinimumGenesis
	// ProfileParams is separately decoded immutable profile data, not genesis state.
	ProfileParams *config.DRWAProfileParams
	DomainSource  func() []byte
	ChainID       []byte
}

type metaControlInitial struct {
	minimum         minimumGenesis
	domain, chainID []byte
	chain           data.ChainHandler
	domainSource    func() []byte
}

type metaControlInitialObservation struct {
	prior                            holderPriorObservation
	minimum                          minimumGenesis
	domain, genesisHash, genesisRoot []byte
}

func newMetaControlInitial(args ArgsFinalityImport, prior *holderPriorReader) *metaControlInitial {
	if prior == nil || args.MetaControlInitial == nil || args.SelfShardID != core.MetachainShardId {
		return nil
	}
	input := args.MetaControlInitial
	minimum := initialProgrammeMinimum(input.Minimum)
	if !minimum.valid() || input.DomainSource == nil || len(input.ChainID) == 0 {
		return nil
	}
	domain := input.DomainSource()
	if len(domain) != prior.codec.hasher.Size() {
		return nil
	}
	return &metaControlInitial{minimum: minimum, domain: bytes.Clone(domain),
		chainID: bytes.Clone(input.ChainID), chain: args.MetaControlPriorChain, domainSource: input.DomainSource}
}

func (i *metaControlInitial) nativeGenesis(codec *registrationRecords) (hash, root []byte, err error) {
	if i == nil || codec == nil || check.IfNil(i.chain) || i.domainSource == nil ||
		!bytes.Equal(i.domainSource(), i.domain) {
		return nil, nil, ErrFinalityImport
	}
	header := i.chain.GetGenesisHeader()
	hash = bytes.Clone(i.chain.GetGenesisHeaderHash())
	if check.IfNil(header) || header.GetShardID() != core.MetachainShardId || len(hash) != codec.hasher.Size() {
		return nil, nil, ErrFinalityImport
	}
	root = bytes.Clone(header.GetRootHash())
	if len(root) != codec.hasher.Size() {
		return nil, nil, ErrFinalityImport
	}
	canonical, err := core.CalculateHash(codec.marshaller, codec.hasher, header)
	if err != nil || !bytes.Equal(canonical, hash) {
		return nil, nil, ErrFinalityImport
	}
	domain, err := common.ComputeDRWANetworkDomain(i.chainID, hash, codec.hasher)
	if err != nil || !bytes.Equal(domain, i.domain) {
		return nil, nil, ErrFinalityImport
	}
	return hash, root, nil
}

// observePriorMetaInitialData binds the complete existing minimum genesis
// items to the actual retained deployment identity and the selected local
// execution parent. It supplies only verified initialization DATA, never
// current INITIAL, absence of later history, a plane predicate or ACK.
func (f *FinalityImport) observePriorMetaInitialData(header *HeaderTimeContext) (metaControlInitialObservation, error) {
	return f.observePriorMetaInitialDataMode(header, false)
}

func (f *FinalityImport) observePriorMetaInitialDataMode(header *HeaderTimeContext, authenticated bool) (metaControlInitialObservation, error) {
	var none metaControlInitialObservation
	if f == nil || f.metaControlPrior == nil || f.metaControlInitial == nil {
		return none, ErrFinalityImport
	}
	i, r := f.metaControlInitial, f.metaControlPrior
	genesis, genesisRoot, err := i.nativeGenesis(r.codec)
	if err != nil {
		return none, err
	}
	// Recover the actual authoritative genesis state through its native
	// header root, never through a caller or a current-state substitute.
	var initial minimumGenesis
	err = r.withNativeSystemTrie(genesisRoot, authenticated, func(tracker state.DataTrieTracker) error {
		var e error
		initial, e = readMinimumGenesisItems(tracker.RetrieveValue)
		if e != nil {
			return e
		}
		if initial != i.minimum {
			return ErrFinalityImport
		}
		if authenticated {
			return r.requireNativeInitialNonmembership(tracker)
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	var minimum minimumGenesis
	out, err := r.withPriorSystemTrieMode(header, authenticated, func(tracker state.DataTrieTracker) error {
		var e error
		minimum, e = readMinimumGenesisItems(tracker.RetrieveValue)
		if e != nil {
			return e
		}
		if minimum != initial {
			return ErrFinalityImport
		}
		if authenticated {
			return r.requireNativeInitialNonmembership(tracker)
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	after, afterRoot, err := i.nativeGenesis(r.codec)
	if err != nil || !bytes.Equal(after, genesis) || !bytes.Equal(afterRoot, genesisRoot) {
		return none, ErrFinalityImport
	}
	return metaControlInitialObservation{prior: out, minimum: minimum,
		domain: bytes.Clone(i.domain), genesisHash: genesis, genesisRoot: genesisRoot}, nil
}
