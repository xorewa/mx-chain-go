package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

type d01HistorySelection struct {
	binding      drwa.NativeInitialPlaneBinding
	epoch        uint32
	nonce, round uint64
}

func (e *drwaFinalityEvidence) selectD01History(header *drwa.HeaderTimeContext,
	binding drwa.HolderAppliedPlaneBinding) (d01HistorySelection, error) {
	var none d01HistorySelection
	if e == nil || e.history == nil {
		return none, e.nativeHistoryUnbound("D01 selected history")
	}
	if header == nil {
		return none, drwa.ErrFinalityImport
	}
	if e.history.localActivation == nil {
		if e.history.shard == core.MetachainShardId {
			return none, drwa.ErrFinalityImport // shard-only reader (role)
		}
		// bindLocalActivation installs it on every shard history.
		return none, vm.DRWAConfigFault("D01 local activation", drwa.ErrFinalityImport)
	}
	h := e.history
	executing, shard := header.HeaderIdentity()
	actualShard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || shard == core.MetachainShardId || shard != h.shard || shard != binding.Shard ||
		actualShard != shard || nonce == 0 {
		return none, drwa.ErrFinalityImport
	}
	active, err := h.localActivation(epoch, round)
	if err != nil || !active {
		return none, drwa.ErrFinalityImport
	}
	prior, selected, root := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(prior) || prior.GetNonce() != nonce-1 || prior.GetEpoch() > epoch || prior.GetRound() >= round ||
		!bytes.Equal(binding.Predecessor, selected) || !bytes.Equal(binding.PredecessorRoot, root) {
		return none, drwa.ErrFinalityImport
	}
	identity := h.deployment()
	if identity == nil {
		return none, h.deploymentFault()
	}
	if !bytes.Equal(identity.Domain(), binding.NetworkDomain) {
		return none, drwa.ErrFinalityImport
	}
	meta := &block.MetaBlock{}
	if err = e.marshaller.Unmarshal(meta, identity.Header()); err != nil {
		return none, drwa.ErrFinalityImport
	}
	return d01HistorySelection{epoch: epoch, nonce: nonce, round: round, binding: drwa.NativeInitialPlaneBinding{
		Shard: shard, Executing: executing, Predecessor: bytes.Clone(selected), Root: bytes.Clone(root),
		Domain: identity.Domain(), GenesisHash: identity.GenesisHash(), GenesisRoot: meta.GetRootHash(),
	}}, nil
}

func (s d01HistorySelection) recheck(header *drwa.HeaderTimeContext) error {
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	executing, headerShard := header.HeaderIdentity()
	if err != nil || shard != s.binding.Shard || headerShard != shard || epoch != s.epoch ||
		nonce != s.nonce || round != s.round || !bytes.Equal(executing, s.binding.Executing) {
		return drwa.ErrFinalityImport
	}
	return nil
}

// ReadNativeD01SelectedHistory is the local execution-history portion of
// S03. It uses the original native header/index and result writers and
// the admitted history bound. A nil origin requests ancestry only.
func (e *drwaFinalityEvidence) ReadNativeD01SelectedHistory(header *drwa.HeaderTimeContext,
	binding drwa.HolderAppliedPlaneBinding, origin []byte) ([]byte, error) {
	selected, err := e.selectD01History(header, binding)
	if err != nil {
		return nil, err
	}
	read, err := e.readSelectedNativeHistoryWalk(selected.binding, bytes.Clone(origin), nil, nil, nil, selectedHistoryD01)
	if errors.Is(err, vm.ErrDRWAExecution) || errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) {
		return nil, err
	}
	if err != nil || selected.recheck(header) != nil ||
		(len(origin) != 0 && len(read) != e.hasher.Size()) {
		return nil, drwa.ErrFinalityImport
	}
	return read, nil
}

// ReadNativeD01SelectedStates returns the exact ordered native committed
// execution observations. No requested root or origin can select the walk.
// The existing history owner bounds and authenticates every persisted result,
// including the original accepted genesis. This conveys no D01 authority.
func (e *drwaFinalityEvidence) ReadNativeD01SelectedStates(header *drwa.HeaderTimeContext,
	binding drwa.HolderAppliedPlaneBinding) ([]drwa.NativeD01SelectedState, int, error) {
	selected, err := e.selectD01History(header, binding)
	if err != nil {
		return nil, 0, err
	}
	h := e.history
	var states []drwa.NativeD01SelectedState
	var next drwa.NativeD01SelectedState
	var remaining int
	_, err = e.readSelectedNativeHistoryWalk(selected.binding, nil, func(root []byte, genesis bool) error {
		if genesis {
			next = drwa.NativeD01SelectedState{Header: bytes.Clone(h.genesisHash), Nonce: h.genesisNonce, Genesis: true}
		}
		next.Root = bytes.Clone(root)
		states = append(states, next)
		return nil
	}, func(parent data.HeaderHandler) error {
		hash, err := core.CalculateHash(e.marshaller, e.hasher, parent)
		if err != nil {
			return drwa.ErrFinalityImport
		}
		active, err := h.localActivation(parent.GetEpoch(), parent.GetRound())
		if err != nil {
			return drwa.ErrFinalityImport
		}
		next = drwa.NativeD01SelectedState{Header: hash, Nonce: parent.GetNonce(), Active: active, V3: parent.IsHeaderV3()}
		return nil
	}, &remaining, selectedHistoryD01)
	if errors.Is(err, vm.ErrDRWAExecution) || errors.Is(err, vm.ErrDRWAValidatorSetUnavailable) {
		return nil, 0, err
	}
	if err != nil || selected.recheck(header) != nil {
		return nil, 0, drwa.ErrFinalityImport
	}
	return states, remaining, nil
}

var _ drwa.NativeD01SelectedStateSource = (*drwaFinalityEvidence)(nil)
