package drwa

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// These TEST ONLY profiles exercise installation boundaries. None is an
// admitted payer, tariff, or class/head selection for a production node.
type x46CoverageReplicaReader struct{}

type x46CoverageUnavailablePrice struct{}

type x46CoverageChangingPrice struct{ calls int }

func (*x46CoverageChangingPrice) IsInterfaceNil() bool { return false }
func (p *x46CoverageChangingPrice) CarrierPrice(class string) (CarrierPrice, error) {
	price, err := (&f1EmergencyPrice{}).CarrierPrice(class)
	p.calls++
	if p.calls >= 3 {
		price.Completion++
	}
	return price, err
}

func (*x46CoverageUnavailablePrice) IsInterfaceNil() bool { return false }
func (*x46CoverageUnavailablePrice) CarrierPrice(string) (CarrierPrice, error) {
	return CarrierPrice{}, ErrCarrierFunding
}

func (*x46CoverageReplicaReader) ReadFinalItem(uint32, []byte, []byte) ([]byte, []byte, error) {
	return nil, nil, ErrEmergencyHead
}

func TestX46EmergencyCoverageInstallationBoundaries(t *testing.T) {
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	classification, err := NewMetaClassification(ArgsMetaClassification{Accounts: meta.n.faults,
		PeerAccounts: qualGenesisAccounts(t, false), Coordinator: qualRegistrationCoordinator()})
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	meta.funding.args.Prices = &x46EmergencyTestPrice{source: 200_000, destination: 1 << 20, completion: 1 << 17}
	replication := &emergencyReplication{owner: meta.o, funding: meta.funding}
	require.NoError(t, replication.bindHistory())
	payer := bytes.Repeat([]byte{0x46}, len(core.SystemAccountAddress))
	source, err := NewEmergencySourceIngress(replication, payer,
		EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096})
	require.NoError(t, err)
	_, err = NewEmergencySourceIngress(nil, payer, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencySourceIngress(replication, core.ESDTSCAddress,
		EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead, "a smart contract cannot be installed as the original payer")
	_, err = NewEmergencySourceIngress(replication, payer, EmergencyIngressWork{Base: 0, PerByte: 1, MaxInput: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencySourceIngress(replication, payer,
		EmergencyIngressWork{Base: 1, PerByte: math.MaxUint64, MaxInput: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead, "the installed ingress cannot overflow its charge")
	require.ErrorIs(t, InstallEmergencyCarrierName(nil, source), ErrCarrierNotExecutableOnMetachain)
	require.ErrorIs(t, InstallEmergencyCarrierName(container, nil), ErrCarrierNotExecutableOnMetachain)
	require.ErrorIs(t, InstallEmergencySourceRoute(container, classification, nil), ErrInvalidRegistryRegistration)
	proof := &x46EmergencyReplicaProof{}
	_, err = NewEmergencyOutcome(nil, proof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 4096, MaxEvidence: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead)
	var nilOutcome *EmergencyOutcome
	require.True(t, nilOutcome.IsInterfaceNil())
	require.ErrorIs(t, classification.SetEmergencyCarrierOutcome(nil), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, classification.SetEmergencyCarrierOutcome(&EmergencyOutcome{replication: replication, proof: proof}),
		ErrInvalidRegistryRegistration, "a callback cannot register before its source driver")
	require.ErrorIs(t, InstallEmergencyOutcomeRoute(classification, nil, nil), ErrInvalidRegistryRegistration)
	require.NoError(t, InstallEmergencySourceRoute(container, classification, source))
	require.Error(t, InstallEmergencyCarrierName(container, source), "a selected carrier name is installed once")
	replication.reader = &x46CoverageReplicaReader{}
	_, err = NewEmergencyOutcome(replication, proof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 1 << 20, MaxEvidence: 1 << 20})
	require.ErrorIs(t, err, ErrEmergencyHead, "the ACK limit must fit prepaid completion gas")
	_, err = NewEmergencyOutcome(replication, proof, EmergencyIngressWork{Base: math.MaxUint64, PerByte: 1,
		MaxInput: 1, MaxEvidence: 1})
	require.ErrorIs(t, err, ErrEmergencyHead, "the installed ACK charge cannot overflow")
	selectedPrices := meta.funding.args.Prices
	meta.funding.args.Prices = &x46CoverageUnavailablePrice{}
	_, err = NewEmergencyOutcome(replication, proof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 4096, MaxEvidence: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead, "an unavailable native completion price cannot install an ACK")
	meta.funding.args.Prices = selectedPrices
	// A missing canonical proof reader cannot make the outcome executable.
	replication.reader = nil
	_, err = NewEmergencyOutcome(replication, proof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 4096, MaxEvidence: 4096})
	require.ErrorIs(t, err, ErrEmergencyHead)
	// The route is still absent after rejected installation.
	require.ErrorIs(t, classification.SetEmergencyCarrierOutcome(&EmergencyOutcome{}), ErrInvalidRegistryRegistration)
	replication.reader = &x46CoverageReplicaReader{}
	outcome, err := NewEmergencyOutcome(replication, proof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 4096, MaxEvidence: 4096})
	require.NoError(t, err)
	require.False(t, outcome.IsInterfaceNil())
	_, err = outcome.Outcome(nil)
	require.ErrorIs(t, err, ErrEmergencyHead)
	ready, err := NewEmergencyCallbackReadiness(outcome, 4096)
	require.NoError(t, err)
	require.ErrorIs(t, InstallEmergencyOutcomeRoute(classification, outcome,
		&emergencyCallbackReadiness{outcome: &EmergencyOutcome{}}), ErrInvalidRegistryRegistration)
	require.NoError(t, InstallEmergencyOutcomeRoute(classification, outcome, ready))
	require.ErrorIs(t, InstallEmergencyOutcomeRoute(classification, outcome, ready), ErrInvalidRegistryRegistration,
		"the selected ACK outcome cannot be registered twice")
	require.Error(t, InstallEmergencySourceRoute(builtInFunctions.NewBuiltInFunctionContainer(), classification, source),
		"a second source driver cannot be attached even with a fresh carrier container")
}

func TestX46EmergencyCoverageDestinationInstallationAndIngress(t *testing.T) {
	local := f1EmergencyNew(t, 0, nil, qualSP227Rosters(t))
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{}
	proof := &x46EmergencySourceProof{}
	work := EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096, MaxEvidence: 4096}
	_, err := NewEmergencyHeadFunction(nil, proof, work)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencyHeadFunction(local.o, nil, work)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencyHeadFunction(local.o, proof, EmergencyIngressWork{})
	require.ErrorIs(t, err, ErrEmergencyHead)
	function, err := NewEmergencyHeadFunction(local.o, proof, work)
	require.NoError(t, err)
	function.SetNewGasConfig(&vmcommon.GasCost{})
	// Owner entry 331 option C: a shard carrier is off the user-callable
	// built-in surface; only its native delivery reaches it.
	require.False(t, function.IsActive())
	require.True(t, function.IsDRWANativeCarrier())
	var nilFunction *EmergencyHeadFunction
	require.True(t, nilFunction.IsInterfaceNil())
	_, err = NewEmergencySCRReadiness(nil, proof, 4096)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencySCRReadiness(local.o, nil, 4096)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencySCRReadiness(local.o, proof, 0)
	require.ErrorIs(t, err, ErrEmergencyHead)
	ready, err := NewEmergencySCRReadiness(local.o, proof, 4096)
	require.NoError(t, err)
	selectedSCR := &smartContractResult.SmartContractResult{Data: []byte(emergencyHeadCarrierFunction + "@00"),
		CallType: vmData.AsynchronousCall, Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: registryDeltaSystemAddress(0), OriginalTxHash: local.o.codec.hasher.Compute("TEST ONLY X46 selected SCR"),
		GasLimit: 4096, GasPrice: 1}
	selected, available, err := ready.Ready(selectedSCR)
	require.ErrorIs(t, err, ErrEmergencyHead, "a selected native carrier needs all six encoded parts")
	require.True(t, selected)
	require.False(t, available)
	body := []byte{1}
	effect := local.o.codec.hasher.Compute(string(body))
	delivery := append(bytes.Clone(effect), 0)
	selectedSCR.Data = bytes.Join([][]byte{[]byte(emergencyHeadCarrierFunction), []byte(hexEncode(body)),
		[]byte(hexEncode(binary.BigEndian.AppendUint64(nil, 1))), []byte(hexEncode(delivery)),
		[]byte(hexEncode(effect)), nil}, []byte{'@'})
	selected, available, err = ready.Ready(selectedSCR)
	require.ErrorIs(t, err, ErrEmergencyHead, "a complete carrier envelope cannot authenticate a malformed body")
	require.True(t, selected)
	require.False(t, available)
	selected, available, err = ready.Ready(nil)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.False(t, selected)
	require.False(t, available)
	selected, available, err = ready.Ready(&smartContractResult.SmartContractResult{Data: []byte("ordinary-selector")})
	require.NoError(t, err)
	require.False(t, selected)
	require.False(t, available)
	// Sweep S2/S3 (18 Dec): a result with the carrier name but not the
	// carrier's sender, receiver, call type and zero value is user-made; it is
	// not selected and takes its ordinary path (formerly: selected, error).
	selected, available, err = ready.Ready(&smartContractResult.SmartContractResult{Data: []byte(emergencyHeadCarrierFunction)})
	require.NoError(t, err, "a user-made shape is not the carrier")
	require.False(t, selected)
	require.False(t, available)
	// The carrier shape without gas is still selected and refused.
	selected, available, err = ready.Ready(&smartContractResult.SmartContractResult{Data: []byte(emergencyHeadCarrierFunction),
		CallType: vmData.AsynchronousCall, Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: registryDeltaSystemAddress(0), OriginalTxHash: local.o.codec.hasher.Compute("TEST ONLY X46 selected SCR")})
	require.ErrorIs(t, err, ErrEmergencyHead, "a selected SCR still needs gas")
	require.True(t, selected)
	require.False(t, available)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.ErrorIs(t, InstallEmergencyDestination(container, function, nil), ErrEmergencyHead)
	require.ErrorIs(t, InstallEmergencyDestination(container, nil, ready), ErrEmergencyHead)
	require.NoError(t, InstallEmergencyDestination(container, function, ready))
	require.Error(t, InstallEmergencyDestination(container, function, ready), "the destination selector is installed once")
	_, err = nilFunction.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{})
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = function.ProcessBuiltinFunction(nil, nil, nil)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = function.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{Function: emergencyHeadCarrierFunction})
	require.ErrorIs(t, err, ErrEmergencyHead)
	oversized := &vmcommon.ContractCallInput{Function: emergencyHeadCarrierFunction,
		RecipientAddr: registryDeltaSystemAddress(0),
		VMInput: vmcommon.VMInput{CallType: vmData.AsynchronousCall, CallValue: big.NewInt(0),
			CallerAddr:     bytes.Clone(core.ESDTSCAddress),
			OriginalTxHash: local.o.codec.hasher.Compute("TEST ONLY X46 oversized carrier"), GasPrice: 1,
			Arguments: [][]byte{bytes.Repeat([]byte{1}, work.MaxInput), {1}}}}
	_, err = function.ProcessBuiltinFunction(nil, nil, oversized)
	require.ErrorIs(t, err, ErrEmergencyHead, "the two carrier arguments share one installed input limit")
}

func TestX46EmergencyCoverageReserveCustody(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	replication := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, replication.bindHistory())
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	identity := EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x46}, len(core.ESDTSCAddress)),
		OriginalHash: w.o.codec.hasher.Compute("TEST ONLY X46 custody"), GasPrice: 1}
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	var nilFunding *CarrierFunding
	_, err := nilFunding.encodeEmergencyReserve(&EmergencyGasReserve{})
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, _, err = w.funding.emergencyReservePlan(identity, nil, nil, nil, 0, 3, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding)
	candidate, predecessor, err := w.o.proposal(w.proposal(s, EmergencyInitialize, 0))
	require.NoError(t, err)
	historyWrite, finalRaw, err := replication.precommitHistoryWrite(s, &candidate, predecessor)
	require.NoError(t, err)
	transition := w.o.codec.hasher.Compute(string(finalRaw))
	plannedLeg, err := replication.candidateLeg(&candidate)
	require.NoError(t, err)
	_, _, err = w.funding.emergencyReservePlan(identity, token, transition, plannedLeg.effect,
		candidate.head.Version, 3, 1, historyWrite)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	missingPayer := identity
	missingPayer.Payer = nil
	_, _, err = w.funding.emergencyReservePlan(missingPayer, token, transition, plannedLeg.effect,
		candidate.head.Version, 3, 1000, historyWrite)
	require.ErrorIs(t, err, ErrCarrierFunding, "the payer is bound into retained custody before any write")
	selectedLimits := w.funding.args.Limits
	w.funding.args.Limits.RetainedBytes = 1
	_, _, err = w.funding.emergencyReservePlan(identity, token, transition, plannedLeg.effect,
		candidate.head.Version, 3, 1000, historyWrite)
	require.Error(t, err, "a precommit cannot exceed the chain-global retained budget")
	w.funding.args.Limits = selectedLimits
	reserveKey, err := w.funding.emergencyReserveKey(plannedLeg.effect)
	require.NoError(t, err)
	account, err := w.funding.codec.state.systemAccount()
	require.NoError(t, err)
	mark := w.n.store.JournalLen()
	require.NoError(t, account.SaveKeyValue(reserveKey, []byte("occupied custody")))
	require.NoError(t, w.o.args.Accounts.SaveAccount(account))
	_, _, err = w.funding.emergencyReservePlan(identity, token, transition, plannedLeg.effect,
		candidate.head.Version, 3, 1000, historyWrite)
	require.ErrorIs(t, err, ErrCarrierFunding, "an existing custody key cannot be reserved again")
	require.NoError(t, w.n.store.RevertToSnapshot(mark))
	_, err = w.funding.AcceptEmergencyReserve(missingPayer, token, transition, plannedLeg.effect,
		candidate.head.Version, 3, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = w.funding.ReadEmergencyReserve(w.o.codec.hasher.Compute("missing custody"))
	require.NoError(t, err)
	// The original reserves source, fanout, completion and retained custody
	// before the head is committed. A repeated original must be refused.
	_, err = replication.stageTokenPrepaid(identity, w.proposal(s, EmergencyInitialize, 0), 1000)
	require.NoError(t, err)
	w.finalize(block)
	c, _, err := w.o.currentCandidate(s)
	require.NoError(t, err)
	leg, err := replication.candidateLeg(c)
	require.NoError(t, err)
	_, err = w.funding.AcceptEmergencyReserve(identity, token, w.o.codec.hasher.Compute("duplicate"), leg.effect, c.head.Version, 3, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding)
	custody, err := w.funding.ReadEmergencyReserve(leg.effect)
	require.NoError(t, err)
	require.NotNil(t, custody)
	raw, err := w.funding.encodeEmergencyReserve(custody)
	require.NoError(t, err)
	decoded, err := w.funding.decodeEmergencyReserve(raw)
	require.NoError(t, err)
	require.Equal(t, custody, decoded)
	_, err = w.funding.decodeEmergencyReserve([]byte("not a custody frame"))
	require.ErrorIs(t, err, ErrCarrierFunding)
	bad := *custody
	bad.Payer = nil
	_, err = w.funding.encodeEmergencyReserve(&bad)
	require.ErrorIs(t, err, ErrCarrierFunding)
	fields, err := w.funding.codec.unframe(raw, 14)
	require.NoError(t, err)
	corrupt := func(index int, value []byte) {
		t.Helper()
		copyFields := make([][]byte, len(fields))
		for i := range fields {
			copyFields[i] = bytes.Clone(fields[i])
		}
		copyFields[index] = value
		frame, e := w.funding.codec.frame(copyFields...)
		require.NoError(t, e)
		_, e = w.funding.decodeEmergencyReserve(frame)
		require.ErrorIs(t, e, ErrCarrierFunding)
	}
	corrupt(0, []byte("wrong custody tag"))
	corrupt(8, []byte{0})
	corrupt(9, []byte{1})
	corrupt(10, bytes.Repeat([]byte{0xff}, int(custody.Legs)*8))
	unused := bytes.Clone(fields[9])
	unused[31] = 1 << 7
	corrupt(9, unused)
	unspent := bytes.Clone(fields[10])
	binary.BigEndian.PutUint64(unspent[:8], custody.LegGas+1)
	corrupt(10, unspent)
	_, err = w.funding.settleEmergencyReserve(leg.effect, custody.Legs, 0)
	require.ErrorIs(t, err, ErrCarrierFunding)
	_, err = w.funding.settleEmergencyReserve(leg.effect, 0, custody.LegGas+1)
	require.ErrorIs(t, err, ErrCarrierFunding)
}

// TEST ONLY: a price provider that changes during one native operation is an
// invalid installation. The funding owner must refuse its second quote, so
// the caller can roll back both retained records in the same native journal.
func TestX46EmergencyCoverageRejectsChangingReservePrice(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	changing := &x46CoverageChangingPrice{}
	w.funding.args.Prices = changing
	identity := EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x46}, len(core.ESDTSCAddress)),
		OriginalHash: w.o.codec.hasher.Compute("TEST ONLY X46 changing price"), GasPrice: 1}
	mark, root := w.n.store.JournalLen(), w.n.root()
	_, err := w.funding.AcceptEmergencyReserve(identity, []byte("RWA-abcdef"),
		w.o.codec.hasher.Compute("TEST ONLY X46 transition"),
		w.o.codec.hasher.Compute("TEST ONLY X46 changing effect"), 1, 3, 1000)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.GreaterOrEqual(t, changing.calls, 3)
	require.NoError(t, w.n.store.RevertToSnapshot(mark))
	require.Equal(t, root, w.n.root())
}

func TestX46EmergencyCoverageReadinessSelection(t *testing.T) {
	var nilSCR *emergencySCRReadiness
	var nilCallback *emergencyCallbackReadiness
	require.True(t, nilSCR.IsInterfaceNil())
	require.True(t, nilCallback.IsInterfaceNil())
	selected, ready, err := nilSCR.Ready(&smartContractResult.SmartContractResult{})
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.False(t, selected)
	require.False(t, ready)
	selected, ready, err = nilCallback.Ready(&smartContractResult.SmartContractResult{})
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.False(t, selected)
	require.False(t, ready)
	_, err = NewEmergencyCallbackReadiness(nil, 10)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = NewEmergencyCallbackReadiness(&EmergencyOutcome{replication: &emergencyReplication{}}, 0)
	require.ErrorIs(t, err, ErrEmergencyHead)
	callback, err := NewEmergencyCallbackReadiness(&EmergencyOutcome{replication: &emergencyReplication{}}, 64)
	require.NoError(t, err)
	selected, ready, err = callback.Ready(nil)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.False(t, selected)
	require.False(t, ready)
	selected, ready, err = callback.Ready(&smartContractResult.SmartContractResult{Data: []byte("ordinary")})
	require.NoError(t, err)
	require.False(t, selected)
	require.False(t, ready)
	// Sweep S2/S3 (18 Dec): the same data without the callback's call type,
	// value, sender (a shard's registry system address) and receiver (the ESDT
	// system contract) is user-made; not selected (formerly: selected, error).
	selected, ready, err = callback.Ready(&smartContractResult.SmartContractResult{Data: []byte("@00@" + hexEncode([]byte(emergencyHeadCarrierFunction)) + "@")})
	require.NoError(t, err)
	require.False(t, selected)
	require.False(t, ready)
	// The callback shape is still selected and refused when malformed.
	selected, ready, err = callback.Ready(&smartContractResult.SmartContractResult{Data: []byte("@00@" + hexEncode([]byte(emergencyHeadCarrierFunction)) + "@"),
		CallType: vmData.AsynchronousCallBack, Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(0), RcvAddr: bytes.Clone(core.ESDTSCAddress)})
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, ready)
}
