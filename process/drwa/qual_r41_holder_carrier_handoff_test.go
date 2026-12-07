package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Test-scoped nativeHolderDecisionCarrierSource (SP2-44/native §7.5 owner).
// Its checked source membership, native roles, non-execution, reserve and
// pending accounting are explicit fixture premises, not a real proof or
// native execution. No protected write or authorization is attempted.
type qualR41HolderCarrier struct {
	observation holderDecisionCarrierObservation
	err         error
}

func (s *qualR41HolderCarrier) IsInterfaceNil() bool { return s == nil }
func (s *qualR41HolderCarrier) ReadVerifiedHolderDecisionCarrier(_ *HeaderTimeContext, _ []byte) (holderDecisionCarrierObservation, error) {
	return s.observation, s.err
}

var _ nativeHolderDecisionCarrierSource = (*qualR41HolderCarrier)(nil)

func TestQualR41HolderCarrierHandoff(t *testing.T) {
	for _, row := range []struct {
		name                     string
		remote, relayed, guarded bool
	}{
		{"remote plain", true, false, false},
		{"remote guarded", true, false, true},
		{"remote relay", true, true, false},
		{"remote guarded relay", true, true, true},
		{"local relay", false, true, false},
		{"local guarded relay", false, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			container := builtInFunctions.NewBuiltInFunctionContainer()
			require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
			header, err := w.setup.source.EvaluatedHeaderTimeContext()
			require.NoError(t, err)
			id, dest := header.HeaderIdentity()
			_, epoch, _, round, err := header.ExecutionCoordinates()
			require.NoError(t, err)
			supplier := &qualR41HolderCarrier{}
			o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
				Setup: w.setup, Holder: w.a, NativeContainer: container,
				Source: nativeValidation.NativeValidationSource{ArgsParser: smartContract.NewArgumentParser(),
					Hasher: w.a.codec.hasher, ProtoMarshalizer: w.a.codec.marshaller},
				EnforcedAt:            func(e uint32, r uint64) bool { return e == epoch && r == round },
				HolderDecisionCarrier: supplier,
			}}
			// Opaque inert document framing only; deliberately no actual
			// authority proof or contract execution.
			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			body := f2ProfileDecisionBody(t, codec, w.request(1), 0, true)
			outer, err := w.a.codec.frame([]byte("fixture certificate document"))
			require.NoError(t, err)
			source := dest
			if row.remote {
				source = (dest + 1) % 3
			}
			tx := &nativeTx.Transaction{SndAddr: sp241SHolder(t, source), RcvAddr: w.holder,
				Value: new(big.Int), GasLimit: 100, Data: []byte(NativeHolderEligibilityFunction + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(outer))}
			if row.relayed {
				tx.RelayerAddr = sp241SHolder(t, source)
				tx.RelayerAddr[0] = 0x42
			}
			if row.guarded {
				tx.GuardianAddr = sp241SHolder(t, source)
				tx.GuardianAddr[0] = 0x43
			}
			hash, err := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, tx)
			require.NoError(t, err)
			payer := tx.SndAddr
			if row.relayed {
				payer = tx.RelayerAddr
			}
			coords := SourceReceiptCoordinates{Shard: source, Epoch: epoch, Round: round}
			receipt := SourceReceipt{OriginalHash: hash, Payer: payer, RefundBeneficiary: make([]byte, 32),
				Source: coords, Updated: coords, Outcome: SourceReceiptPending}
			observed := holderDecisionCarrierObservation{original: tx, roles: nativeValidation.NativeOriginalSourceFacts{
				OriginalHash: hash, Sender: tx.SndAddr, Guardian: tx.GuardianAddr, Relayer: tx.RelayerAddr, FeePayer: payer,
				SourceShard: source, Guarded: row.guarded, Relayed: row.relayed}, sourceReceipt: receipt,
				destinationHeader: id, destinationShard: dest, destinationGas: 50, sourceDidNotExecute: true}
			supplier.observation = observed
			root, journal := w.n.root(), w.n.store.JournalLen()
			got, err := o.readHolderDecisionCarrierHandoff(hash)
			require.NoError(t, err)
			require.Equal(t, source, got.identity.sourceShard)
			require.Equal(t, dest, got.identity.destinationShard)
			require.Equal(t, payer, got.payer)
			require.Equal(t, row.relayed, got.roles.Relayed)
			require.Equal(t, row.guarded, got.roles.Guarded)
			require.Equal(t, body, got.frame.body)
			require.Equal(t, outer, got.frame.certificates)
			require.Equal(t, uint64(50), got.gas)
			require.Equal(t, uint64(1), got.epoch)
			require.Equal(t, []byte(sp238SToken), got.token)
			require.Equal(t, w.holder, got.holder)
			require.Equal(t, w.ceb.hash, got.cebHash)
			require.Equal(t, w.ceb.commitment(t), got.dependencies)
			got.payer[0] ^= 1
			got.roles.Sender[0] ^= 1
			got.identity.hash[0] ^= 1
			got, err = o.readHolderDecisionCarrierHandoff(hash)
			require.NoError(t, err)
			require.Equal(t, payer, got.payer)
			require.Equal(t, hash, got.identity.hash)
			for _, change := range []func(*holderDecisionCarrierObservation){
				func(v *holderDecisionCarrierObservation) { v.original = nil },
				func(v *holderDecisionCarrierObservation) { v.sourceDidNotExecute = false },
				func(v *holderDecisionCarrierObservation) { v.destinationGas = 0 },
				func(v *holderDecisionCarrierObservation) { v.destinationGas = 101 },
				func(v *holderDecisionCarrierObservation) { v.destinationHeader = bytes.Repeat([]byte{9}, 32) },
				func(v *holderDecisionCarrierObservation) { v.destinationShard = (dest + 1) % 3 },
				func(v *holderDecisionCarrierObservation) { v.roles.OriginalHash = bytes.Repeat([]byte{9}, 32) },
				func(v *holderDecisionCarrierObservation) { v.roles.FeePayer = nil },
				func(v *holderDecisionCarrierObservation) { v.sourceReceipt = SourceReceipt{} },
				func(v *holderDecisionCarrierObservation) { v.sourceReceipt.Outcome = SourceReceiptRefused },
				func(v *holderDecisionCarrierObservation) {
					v.sourceReceipt.RefundedGas = 1
					v.sourceReceipt.RefundKnown = true
					v.sourceReceipt.RefundBeneficiary = bytes.Repeat([]byte{9}, 32)
				},
			} {
				next := observed
				change(&next)
				supplier.observation = next
				_, err = o.readHolderDecisionCarrierHandoff(hash)
				require.Error(t, err)
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
			}
			// Inert invalid documents are refused by the destination
			// frame/body reader even when the fixture producer identifies
			// their exact original. No admission or execution is attempted.
			for _, data := range []string{
				NativeHolderEligibilityFunction + "@invalid-hex@" + hex.EncodeToString(outer),
				NativeHolderEligibilityFunction + "@01@" + hex.EncodeToString(outer),
			} {
				other := *tx
				other.Data = []byte(data)
				otherHash, e := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, &other)
				require.NoError(t, e)
				next := observed
				next.original, next.roles.OriginalHash, next.sourceReceipt.OriginalHash = &other, otherHash, otherHash
				supplier.observation = next
				_, e = o.readHolderDecisionCarrierHandoff(otherHash)
				require.Error(t, e)
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
			}
			supplier.observation = observed
			if row.remote && !row.relayed && !row.guarded {
				// A carrier's earlier exact CEB cannot substitute for the
				// local current bundle. Prepare alone changes no current pointer.
				target := w.targetCEB()
				w.prepare(target)
				_, err = o.readHolderDecisionCarrierHandoff(hash)
				require.NoError(t, err)
				w.currentize(target)
				w.lifecycle(2, "OPEN")
				_, err = o.readHolderDecisionCarrierHandoff(hash)
				require.Error(t, err)
				root, journal = w.n.root(), w.n.store.JournalLen()
			}
			originalSource := o.args.Setup.source
			o.args.Setup.source = sp238HIssued{err: errors.New("test-scoped no evaluated header")}
			_, err = o.readHolderDecisionCarrierHandoff(hash)
			require.Error(t, err)
			o.args.Setup.source = originalSource
			supplier.err = errors.New("test-scoped carrier unavailable")
			_, err = o.readHolderDecisionCarrierHandoff(hash)
			require.ErrorIs(t, err, supplier.err)
			o.args.HolderDecisionCarrier = nil
			_, err = o.readHolderDecisionCarrierHandoff(hash)
			require.Error(t, err)
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
			// The legacy writer is still unavailable for these profiles.
			_, err = o.parseHolderDecisionOriginal(tx)
			require.Error(t, err)
		})
	}
}

// Exercise the shared inert document decoder independently of route
// authorization. These are ordinary format checks, not invocation tests.
func TestQualR41HolderCarrierFrameValidation(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: w.setup, Holder: w.a, NativeContainer: container,
		Source:     nativeValidation.NativeValidationSource{ArgsParser: smartContract.NewArgumentParser()},
		EnforcedAt: func(uint32, uint64) bool { return true },
	}}
	name := NativeHolderFinancialCrimeFunction
	outer, err := w.a.codec.frame([]byte("test-scoped document"))
	require.NoError(t, err)
	encoded := hex.EncodeToString(outer)
	for _, data := range []string{
		name + "@" + string(bytes.Repeat([]byte("a"), 4*holderSyntheticRecordBytes+1)),
		"ordinary@01@" + encoded,
		name + "@not-hex@" + encoded,
		name + "@AA@" + encoded,
		name + "@01@01",
	} {
		_, err = o.parseHolderDecisionFrame(&nativeTx.Transaction{Data: []byte(data)})
		require.Error(t, err)
	}
	tx := &nativeTx.Transaction{Data: []byte(name + "@01@" + encoded)}
	_, err = o.parseHolderDecisionFrame(tx)
	require.NoError(t, err)
	source := o.args.Setup.source
	o.args.Setup.source = sp238HIssued{err: errors.New("header unavailable")}
	_, err = o.parseHolderDecisionFrame(tx)
	require.Error(t, err)
	o.args.Setup.source = source
	o.args.EnforcedAt = func(uint32, uint64) bool { return false }
	_, err = o.parseHolderDecisionFrame(tx)
	require.Error(t, err)
}
