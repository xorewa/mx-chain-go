package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This source stands in for the selected canonical proof producer. The native
// credit reader still verifies every item against its final shard result.
type x43RootAckEvidence struct {
	bundles  []RootAckEvidence
	activate func(uint32)
	fail     *uint32
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This test-only destination fixture enters the exact selected C8 writer and
// canonical proof reader through the real metachain V2 processor. The source
// shard supplies the same signed original in the external test below.
func X43RootPaidAckDestinationForTest(t *testing.T) ([]byte, func(*nativeTx.Transaction) ([]data.TransactionHandler, *big.Int)) {
	prices := make(map[string]CarrierPrice, len(sp238SPrices)+1)
	for class, price := range sp238SPrices {
		prices[class] = price
	}
	prices[RootAckCreditCarrierClass] = CarrierPrice{Source: x43R2AckStorageBudget}
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{RootAckCreditFunctionName}, prices: prices})
	w := p.r.w
	selected, _, err := x54Q03Selected(x54Q03PacketBytes(t), RootDrwaAuthAdmin)
	require.NoError(t, err)
	x54TestOnlyAssignCreditKeys(&selected)
	selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY measurement ceiling.
	base := &x54TestOnlyRootSource{selected: selected, initial: true, start: true, terminal: true}
	host := sp223New(t, sp223Ample())
	newOwner := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit) {
		source, e := NewRootCanonicalAckSource(base)
		require.NoError(t, e)
		writer, boundary := x54RootWriter(t, w.store, source)
		credit, e := NewRootNativeAckCredit(writer, host.host)
		require.NoError(t, e)
		return writer, boundary, credit
	}
	writer, boundary, _ := newOwner()
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary, _ = newOwner()
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, _, credit := newOwner()
	evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
	acks := make([]*sp223Ack, 3)
	for shard := uint32(0); shard < 3; shard++ {
		ack, _ := x54RootCanonicalAck(t, base.selected, RootFenceDisseminating, shard)
		acks[shard] = ack
		key, _, e := convergenceAckItem(writer.codec, base.selected.PhaseBindings[0], shard)
		require.NoError(t, e)
		bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key), Marker: x54RootItemEvidence(t, ack, base.selected.Keys.History)}
		for _, stateKey := range [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity, base.selected.Keys.Current, base.selected.Keys.Fence} {
			bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
		}
		evidence.bundles[shard] = bundle
	}
	evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
	// The ADMITted storage component is a test-only probe. It does not bind
	// the full production tariff or satisfy the production schedule gate.
	paid, err := NewRootPaidAckCarrier(writer, credit, evidence, p.funding.args.Prices)
	require.NoError(t, err)
	classification := &MetaClassification{stores: []state.AccountsAdapter{w.store}, extensions: w.candidate.extensions}
	require.NoError(t, InstallRootPaidAckCarrier(classification, paid))
	p.data = []byte(RootAckCreditFunctionName + "@" + hexEncode(base.selected.TransitionID) + "@" + hexEncode([]byte{byte(RootFenceDisseminating)}))
	return bytes.Clone(p.data), func(tx *nativeTx.Transaction) ([]data.TransactionHandler, *big.Int) {
		w.confirmEpoch()
		code, e := w.processor.ExecuteSmartContractTransaction(tx, nil, w.target(t))
		require.NoError(t, e)
		require.Equal(t, vmcommon.Ok, code)
		p.requireProcessorV2()
		output := w.lastOutput()
		require.NotNil(t, output)
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		_, e = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
		require.NoError(t, e)
		fee, _ := w.fees()
		return w.results(), new(big.Int).Set(fee)
	}
}

func (s *x43RootAckEvidence) IsInterfaceNil() bool { return s == nil }
func (s *x43RootAckEvidence) RootAckEvidence(_ RootSelectedRecord, _ RootFencePhase, shard uint32) (RootAckEvidence, error) {
	if s.fail != nil && shard == *s.fail {
		return RootAckEvidence{}, ErrRootEffectivity
	}
	if s.activate != nil {
		s.activate(shard)
	}
	return s.bundles[shard], nil
}

type x43RootAckPrices struct{ price CarrierPrice }

type x43MissingSystemStore struct{ state.AccountsAdapter }

func (*x43MissingSystemStore) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	return nil, ErrRootEffectivity
}

type x43DifferentOriginReader struct{ RootFinalItemReader }

func (r *x43DifferentOriginReader) ReadFinalItem(shard uint32, key, proof []byte) ([]byte, []byte, error) {
	origin, value, err := r.RootFinalItemReader.ReadFinalItem(shard, key, proof)
	if err == nil && len(origin) != 0 {
		origin = bytes.Clone(origin)
		origin[0] ^= 1
	}
	return origin, value, err
}

func (s *x43RootAckPrices) IsInterfaceNil() bool { return s == nil }
func (s *x43RootAckPrices) CarrierPrice(class string) (CarrierPrice, error) {
	if class != RootAckCreditCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return s.price, nil
}

func TestC2JRootPaidAckAllShardCredit(t *testing.T) {
	_, err := NewRootPaidAckCarrier(nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	var missing *RootPaidAckCarrier
	require.True(t, missing.IsInterfaceNil())
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selection.selected)
	selection.selected.Bounds.proofBytes = 1 << 20 // TEST-ONLY measurement ceiling; no selected R2 gas value.
	base := &x54TestOnlyRootSource{selected: selection.selected, initial: true, start: true, terminal: true}
	host := sp223New(t, sp223Ample())
	newOwner := func() (*RootNativeWriter, *RollbackContainment, *RootNativeAckCredit) {
		source, err := NewRootCanonicalAckSource(base)
		require.NoError(t, err)
		writer, boundary := x54RootWriter(t, meta.store, source)
		credit, err := NewRootNativeAckCredit(writer, host.host)
		require.NoError(t, err)
		return writer, boundary, credit
	}
	writer, boundary, _ := newOwner()
	require.NoError(t, writer.WriteInitial())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary, _ = newOwner()
	require.NoError(t, writer.Start())
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	writer, boundary, credit := newOwner()
	evidence := &x43RootAckEvidence{bundles: make([]RootAckEvidence, 3)}
	acks := make([]*sp223Ack, 3)
	for shard := uint32(0); shard < 3; shard++ {
		ack, _ := x54RootCanonicalAck(t, base.selected, RootFenceDisseminating, shard)
		acks[shard] = ack
		key, _, err := convergenceAckItem(writer.codec, base.selected.PhaseBindings[0], shard)
		require.NoError(t, err)
		bundle := RootAckEvidence{Ack: x54RootItemEvidence(t, ack, key), Marker: x54RootItemEvidence(t, ack, base.selected.Keys.History)}
		for _, stateKey := range [][]byte{base.selected.Keys.OldVersion, base.selected.Keys.OldIdentity, base.selected.Keys.Current, base.selected.Keys.Fence} {
			bundle.State = append(bundle.State, x54RootItemEvidence(t, ack, stateKey))
		}
		evidence.bundles[shard] = bundle
	}
	evidence.activate = func(shard uint32) { host.enter(acks[shard]) }
	price := &x43RootAckPrices{price: CarrierPrice{Source: 1000}} // TEST-ONLY budget, never a normative tariff.
	_, err = NewRootPaidAckCarrier(writer, credit, nil, price)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewRootPaidAckCarrier(writer, credit, evidence, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	paid, err := NewRootPaidAckCarrier(writer, credit, evidence, price)
	require.NoError(t, err)
	require.False(t, paid.IsInterfaceNil())
	require.ErrorIs(t, InstallRootPaidAckCarrier(nil, paid), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, InstallRootPaidAckCarrier(&MetaClassification{}, paid), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, InstallRootPaidAckCarrier(&MetaClassification{stores: []state.AccountsAdapter{qualGenesisAccounts(t, false)}}, paid),
		ErrInvalidRegistryRegistration, "a different metachain store cannot borrow the selected root")
	classification := &MetaClassification{stores: []state.AccountsAdapter{meta.store}}
	require.NoError(t, InstallRootPaidAckCarrier(classification, paid))
	require.ErrorIs(t, InstallRootPaidAckCarrier(classification, paid), ErrInvalidRegistryRegistration)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallType: vmData.DirectCall, GasProvided: 1000,
		Arguments: [][]byte{base.selected.TransitionID, {byte(RootFenceDisseminating)}}, CallValue: big.NewInt(0)},
		RecipientAddr: core.ESDTSCAddress, Function: RootAckCreditFunctionName}
	before, journal := qualSP224State(t, meta.store)
	foreign := *input
	foreign.Arguments = [][]byte{bytes.Repeat([]byte{0x55}, len(base.selected.TransitionID)), {byte(RootFenceDisseminating)}}
	_, _, err = paid.Drive(&foreign, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "foreign transition cannot borrow this phase")
	foreign = *input
	foreign.Arguments = [][]byte{base.selected.TransitionID, {byte(RootFenceTargetReadiness)}}
	_, _, err = paid.Drive(&foreign, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "future phase cannot borrow this budget")
	foreign = *input
	foreign.Function = "DRWAOther"
	_, _, err = paid.Drive(&foreign, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "another driver cannot call this owner")
	_, _, err = paid.Drive(nil, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "missing native call must refuse")
	_, _, err = paid.Drive(input, 999)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	price.price.Source = 0
	_, _, err = paid.Drive(input, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding, "missing active price must refuse")
	price.price.Source = 1000
	price.price.Destination = 1
	_, _, err = paid.Drive(input, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding, "a direct presentation cannot silently accept a cross-shard price")
	price.price.Destination = 0
	failedShard := uint32(2)
	evidence.fail = &failedShard
	_, _, err = paid.Drive(input, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "missing third-shard witness must roll back the phase")
	evidence.fail = nil
	evidence.bundles[2].Marker = []byte("foreign canonical item")
	_, _, err = paid.Drive(input, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "last-shard proof failure must roll back two earlier credits")
	evidence.bundles[2].Marker = x54RootItemEvidence(t, acks[2], base.selected.Keys.History)
	after, afterJournal := qualSP224State(t, meta.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	output, remaining, err := paid.Drive(input, 1000)
	require.NoError(t, err)
	require.Zero(t, remaining)
	require.EqualValues(t, 0, output.GasRemaining)
	_, err = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	_, _, credit = newOwner()
	_, err = credit.ReadCompletedPhase(base.selected, RootFenceDisseminating)
	require.NoError(t, err)
	_, _, err = paid.Drive(input, 1000)
	require.ErrorIs(t, err, ErrRootEffectivity, "a second paid presentation cannot reopen the phase")
	_, err = NewRootPaidAckCarrier(paid.writer, paid.credit, evidence, price)
	require.NoError(t, err)
	bound := paid.writer.source.(*RootCanonicalAckSource)
	bound.credits = nil
	_, err = NewRootPaidAckCarrier(paid.writer, paid.credit, evidence, price)
	require.ErrorIs(t, err, ErrRootEffectivity, "the credit must remain bound to the writer's selected source")
	bound.credits = paid.credit

	require.ErrorIs(t, (*RootNativeAckCredit)(nil).Credit(RootFenceDisseminating, 0, nil, nil), ErrRootEffectivity)
	tooMany := make([][]byte, maxCarrierLegs+1)
	require.ErrorIs(t, paid.credit.Credit(RootFenceDisseminating, 0, evidence.bundles[0].Ack,
		evidence.bundles[0].Marker, tooMany...), ErrRootEffectivity, "proof count must be bounded before proof reads")
	host.enter(acks[0])
	oldReader := paid.credit.reader
	paid.credit.reader = &x43DifferentOriginReader{RootFinalItemReader: oldReader}
	require.ErrorIs(t, paid.credit.Credit(RootFenceDisseminating, 0, evidence.bundles[0].Ack,
		evidence.bundles[0].Marker, evidence.bundles[0].State...), ErrRootEffectivity,
		"a second canonical origin cannot replace the credited shard")
	paid.credit.reader = oldReader
	oldAccounts := meta.store.AccountsAdapter
	meta.store.AccountsAdapter = &x43MissingSystemStore{AccountsAdapter: oldAccounts}
	require.ErrorIs(t, paid.credit.Credit(RootFenceDisseminating, 0, nil, nil), ErrRootEffectivity,
		"unavailable native account must refuse")
	meta.store.AccountsAdapter = oldAccounts
	qualRecordPut(t, meta.store, base.selected.CreditKeys[0], []byte("corrupt retained credit"))
	require.ErrorIs(t, paid.credit.Credit(RootFenceDisseminating, 0, nil, nil), ErrRootEffectivity,
		"a malformed retained bitmap must refuse")
}
