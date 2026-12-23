package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC proof oracle and CEB authority; native head, family owner,
// classified finality link, paid driver and durable credit are production.
func TestQualX71JoinedFamilyFirstConsumerUsesSharedR1Activation(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence} {
		t.Run(family, func(t *testing.T) {
			f, tr := x71JoinedFamilyHead(t, family)
			w, nativeOwner := x71JoinedReceivingWorld(t, f, family)
			binding := w.binding(tr)
			require.NoError(t, w.records.create(tr))
			_, err := w.store.Commit()
			require.NoError(t, err)
			ack := sp223Acknowledge(t, 0, 11, binding)
			host, finality := qualF3R1NativeHost(t, w.store, ack.f.reader, w.limits, 3)
			require.NoError(t, host.SetFamilyOwner(family, nativeOwner))
			presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: w.store,
				Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096, Shards: 3, Host: host})
			require.NoError(t, err)
			phase := string(tr.context.phase)
			source, err := host.NativePhaseSource(family, phase)
			require.NoError(t, err)
			require.NoError(t, presenter.SetPhase(family, phase, source, nil))
			drivers, err := NewPhaseDrivers(&BootstrapStateOrigin{}, presenter)
			require.NoError(t, err)
			require.NoError(t, drivers.SetHeaderTimeSource(sp238HIssued{}))
			require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
			for _, m := range ack.f.metas[1:] {
				encoded := ack.f.encode(t, m)
				require.NoError(t, finality.BeginBlock(m, ack.f.hash(encoded)))
				finality.EndBlock(true)
				_, err = w.store.Commit()
				require.NoError(t, err)
			}
			b := &block.MetaBlockV3{}
			require.NoError(t, ack.f.r.codec.marshaller.Unmarshal(b, ack.f.w.Consumer))
			require.NoError(t, finality.BeginBlock(b, ack.f.bHash))
			input := sp238Call(PhaseAcknowledgeFunctionName, []byte(family), []byte(phase), tr.token,
				sp238Index(0), ack.origin, ack.evidence(t, binding))
			denied := errors.New("joined source activation refused")
			host.args.Reader.activation = func(epoch uint32, round uint64) error {
				if epoch == 3 && round == 21 {
					return denied
				}
				return nil
			}
			before := w.root()
			journal := w.store.JournalLen()
			_, _, err = drivers.Drive(input, sp238AcknowledgePrice)
			require.ErrorIs(t, err, denied)
			require.Equal(t, before, w.root())
			require.Equal(t, journal, w.store.JournalLen())
			host.args.Reader.activation = func(uint32, uint64) error { return nil }
			_, left, err := drivers.Drive(input, sp238AcknowledgePrice)
			require.NoError(t, err)
			require.Zero(t, left)
			_, progress, err := w.records.observe(tr)
			require.NoError(t, err)
			require.Equal(t, byte(1), progress.bitmap[0]&1)
		})
	}
}
