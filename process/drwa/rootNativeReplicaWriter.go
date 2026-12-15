package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootNativeReplicaSource authenticates a canonical-final metachain object
// and its exact replica route before local application. The selected record,
// phase binding and charged work come from the same source, not the carrier.
type RootNativeReplicaSource interface {
	RootNativeSelectedSource
	VerifyReplica(RootSelectedRecord, RootFencePhase, uint32) error
}

type ArgsRootNativeReplicaWriter struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	Boundary    *RollbackContainment
	Source      RootNativeReplicaSource
	Shard       uint32
}

// RootNativeReplicaWriter applies one ordered root replica in the execution
// shard's actual system account, then writes the native convergence ACK item
// inside the same rollback-contained operation. It never credits that ACK on
// the metachain: the canonical convergence host must prove and credit it.
type RootNativeReplicaWriter struct {
	base   *RootNativeWriter
	source RootNativeReplicaSource
	ack    *ConvergenceAckWriter
	shard  uint32
}

func NewRootNativeReplicaWriter(args ArgsRootNativeReplicaWriter) (*RootNativeReplicaWriter, error) {
	if args.Shard == core.MetachainShardId || args.Source == nil || args.Source.IsInterfaceNil() {
		return nil, ErrRootEffectivity
	}
	base, err := NewRootNativeWriter(ArgsRootNativeWriter{Accounts: args.Accounts, Marshaller: args.Marshaller,
		Hasher: args.Hasher, RecordBytes: args.RecordBytes, Boundary: args.Boundary, Source: args.Source})
	if err != nil {
		return nil, err
	}
	ack, err := NewConvergenceAckWriter(base.codec, args.Shard)
	if err != nil {
		return nil, err
	}
	return &RootNativeReplicaWriter{base: base, source: args.Source, ack: ack, shard: args.Shard}, nil
}

func (w *RootNativeReplicaWriter) IsInterfaceNil() bool { return w == nil }

func (w *RootNativeReplicaWriter) selected() (rootNativeBuilt, error) {
	if w == nil || w.base == nil || w.source == nil {
		return rootNativeBuilt{}, ErrRootEffectivity
	}
	b, err := w.base.selected()
	if err != nil || w.shard >= uint32(len(b.selected.Shards)) || b.selected.Shards[w.shard] != w.shard {
		return rootNativeBuilt{}, ErrRootEffectivity
	}
	return b, nil
}

// WriteInitial requires canonical-final proof of the original metachain root
// and writes the same explicit inactive fence on this shard. The base writer
// enforces one native journal and refuses any existing/conflicting record.
func (w *RootNativeReplicaWriter) WriteInitial() error {
	b, err := w.selected()
	if err != nil || w.source.VerifyReplica(b.selected, 0, w.shard) != nil {
		return ErrRootEffectivity
	}
	return w.base.writeInitial(b)
}

func (w *RootNativeReplicaWriter) marker(b rootNativeBuilt, phase RootFencePhase) ([]byte, error) {
	return w.base.codec.frameBatch(true, b.digest, b.selected.TransitionID, []byte{byte(phase)})
}

func (w *RootNativeReplicaWriter) localState(account state.UserAccountHandler, b rootNativeBuilt, phase RootFencePhase) error {
	k := b.selected.Keys
	if rootNativeValue(account, k.OldVersion, b.old.body) != nil ||
		rootNativeValue(account, k.OldIdentity, b.old.ref.version.Hash) != nil {
		return ErrRootEffectivity
	}
	current, fence := b.old.currentValue, b.selected.PriorFence
	if phase >= RootFenceDisseminating {
		fence = b.active
	}
	if phase >= RootFenceCurrentConvergence {
		current = b.target.currentValue
	}
	if phase >= RootFenceClearConvergence {
		fence = b.clear
	}
	if rootNativeValue(account, k.Current, current) != nil || rootNativeValue(account, k.Fence, fence) != nil {
		return ErrRootEffectivity
	}
	if phase >= RootFenceTargetReadiness {
		if rootNativeValue(account, k.TargetVersion, b.target.body) != nil ||
			rootNativeValue(account, k.TargetIdentity, b.target.ref.version.Hash) != nil {
			return ErrRootEffectivity
		}
	} else if rootNativeValue(account, k.TargetVersion, nil) != nil || rootNativeValue(account, k.TargetIdentity, nil) != nil {
		return ErrRootEffectivity
	}
	marker := b.initialHistory
	if phase != 0 {
		var err error
		marker, err = w.marker(b, phase)
		if err != nil {
			return ErrRootEffectivity
		}
	}
	return rootNativeValue(account, k.History, marker)
}

// Apply accepts only the next root object or an exact same-phase replay. The
// ACK is written after local application; both writes are one native journal.
func (w *RootNativeReplicaWriter) Apply(phase RootFencePhase) error {
	b, err := w.selected()
	if err != nil || phase < RootFenceDisseminating || phase > RootFenceClearConvergence ||
		w.source.VerifyReplica(b.selected, phase, w.shard) != nil {
		return ErrRootEffectivity
	}
	account, err := w.base.account()
	if err != nil {
		return err
	}
	prior, duplicate := RootFencePhase(phase-1), false
	if w.localState(account, b, prior) != nil {
		if w.localState(account, b, phase) != nil {
			return ErrRootEffectivity
		}
		duplicate = true
	}
	marker, err := w.marker(b, phase)
	if err != nil {
		return ErrRootEffectivity
	}
	k := b.selected.Keys
	var records []r04RecordWork
	if !duplicate {
		switch phase {
		case RootFenceDisseminating:
			records = append(records, r04RecordWork{k.Fence, b.active})
		case RootFenceTargetReadiness:
			records = append(records, r04RecordWork{k.TargetVersion, b.target.body},
				r04RecordWork{k.TargetIdentity, b.target.ref.version.Hash})
		case RootFenceCurrentConvergence:
			records = append(records, r04RecordWork{k.Current, b.target.currentValue})
		case RootFenceClearConvergence:
			records = append(records, r04RecordWork{k.Fence, b.clear})
		}
		records = append(records, r04RecordWork{k.History, marker})
	}
	binding := b.selected.PhaseBindings[phase-RootFenceDisseminating]
	ackKey, ackValue, err := convergenceAckItem(w.base.codec, binding, w.shard)
	if err != nil {
		return ErrRootEffectivity
	}
	// The selected bounds must include the local object and the durable ACK.
	work := append(append([]r04RecordWork(nil), records...), r04RecordWork{ackKey, ackValue})
	if w.base.preflight(b, work) != nil {
		return ErrRootEffectivity
	}
	return w.base.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		account, e := w.base.account()
		if e != nil {
			return nil, e
		}
		if duplicate {
			if w.localState(account, b, phase) != nil {
				return nil, ErrRootEffectivity
			}
		} else {
			if w.localState(account, b, prior) != nil {
				return nil, ErrRootEffectivity
			}
			for _, record := range records {
				if e = account.SaveKeyValue(record.key, record.value); e != nil {
					return nil, e
				}
			}
			if e = w.base.codec.state.accounts.SaveAccount(account); e != nil {
				return nil, e
			}
		}
		// Acknowledge reloads the account, so it sees the just-applied object.
		return nil, w.ack.Acknowledge(bytes.Clone(binding))
	})
}
