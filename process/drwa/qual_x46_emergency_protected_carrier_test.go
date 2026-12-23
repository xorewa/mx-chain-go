package drwa

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/vm"
)

// TEST ONLY witness supplier. It controls availability, not authority: the
// destination checks its bytes with the native canonical result reader.
type x46EmergencySourceProof struct {
	evidence  []byte
	available bool
	err       error
}

func (p *x46EmergencySourceProof) IsInterfaceNil() bool { return p == nil }
func (p *x46EmergencySourceProof) FinalEmergencyHeadProof(EmergencyHead, string, uint64, []byte) ([]byte, bool, error) {
	return bytes.Clone(p.evidence), p.available, p.err
}

type x46EmergencyReplicaProof struct {
	evidence  []byte
	available bool
	err       error
}

func TestX46EmergencyCallbackReadinessBoundsSelectedPayload(t *testing.T) {
	ready, err := NewEmergencyCallbackReadiness(&EmergencyOutcome{replication: &emergencyReplication{}}, 1024)
	require.NoError(t, err)
	data := append([]byte("@00@"+hexEncode([]byte(emergencyHeadCarrierFunction))+"@"), bytes.Repeat([]byte{'a'}, 1<<20)...)
	// Sweep S2/S3 (18 Dec): the bound applies to a SELECTED callback, which
	// now needs the callback's shape (call type, zero value, a shard's
	// registry system address to the ESDT system contract).
	selected, available, err := ready.Ready(&smartContractResult.SmartContractResult{Data: data, CallType: vmData.AsynchronousCallBack,
		Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(0), RcvAddr: bytes.Clone(core.ESDTSCAddress)})
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, available)
	selected, available, err = ready.Ready(&smartContractResult.SmartContractResult{Data: data})
	require.NoError(t, err, "the same data in a user-made shape is not selected")
	require.False(t, selected)
	require.False(t, available)
	selected, available, err = ready.Ready(&smartContractResult.SmartContractResult{Data: []byte("@00@" + hexEncode([]byte("ordinary")))})
	require.NoError(t, err)
	require.False(t, selected)
	require.False(t, available)
}

func (p *x46EmergencyReplicaProof) IsInterfaceNil() bool { return p == nil }
func (p *x46EmergencyReplicaProof) FinalEmergencyReplicaProof(EmergencyHeadSubject, uint64, uint32) ([]byte, bool, error) {
	return bytes.Clone(p.evidence), p.available, p.err
}

// This component test crosses the protected original and destination
// functions with a real in-process canonical source witness. It does not
// claim C2-J until the installed processor, callback and setup reader cross.
func TestX46EmergencyProtectedCarrierStage(t *testing.T) {
	all := qualSP227Rosters(t)
	setup, _, _ := sp238SSealedOps(t)
	meta := f1EmergencyNewOnStore(t, core.MetachainShardId, nil, all, setup.m.meta.store)
	meta.p.context.CEBHash = bytes.Clone(setup.m.ceb.hash)
	meta.funding.args.Prices = &x46EmergencyTestPrice{source: 200_000, destination: 1 << 20, completion: 1 << 17}
	r := &emergencyReplication{owner: meta.o, funding: meta.funding}
	require.NoError(t, r.bindHistory())
	reader := &setupNativeEmergencyReader{origin: setup.m.origin, history: r}
	meta.p.context.Lifecycle = "SETUP_SEALED"
	_, err := reader.CurrentTokenEmergencyHead(setup.i.token)
	require.ErrorIs(t, err, ErrEmergencyHead, "an absent token head never opens the fence")
	meta.p.context.Lifecycle = "SETUP"
	payer := bytes.Repeat([]byte{0x46}, len(core.SystemAccountAddress))
	source, err := NewEmergencySourceIngress(r, payer, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 100_000})
	require.NoError(t, err)
	s := EmergencyHeadSubject{Token: bytes.Clone(setup.i.token), Subject: bytes.Clone(setup.i.token), Scope: EmergencyTokenScope}
	p := meta.proposal(s, EmergencyInitialize, 0)
	original := &vmcommon.ContractCallInput{Function: EmergencyStageFunctionName, RecipientAddr: bytes.Clone(core.ESDTSCAddress),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(payer), CallValue: big.NewInt(0), CallType: vmData.DirectCall,
			GasPrice: 1, GasProvided: 5_000_000, CurrentTxHash: meta.o.codec.hasher.Compute("TEST ONLY X46 native original"),
			OriginalCallerAddr: bytes.Clone(payer),
			Arguments: [][]byte{bytes.Clone(p.Token), []byte(p.Operation), binary.BigEndian.AppendUint64(nil, p.PreviousVersion),
				bytes.Clone(p.PreviousID), bytes.Clone(p.AuthorityVersion), bytes.Clone(p.Authorization), binary.BigEndian.AppendUint64(nil, p.Mask)}}}
	mb := meta.n.next(false)
	require.NoError(t, meta.n.begin(mb))
	initialRoot, initialJournal := meta.n.root(), meta.n.store.JournalLen()
	_, _, err = source.Drive(original, 1)
	require.Error(t, err, "an unpaid original cannot create a head")
	require.Equal(t, initialRoot, meta.n.root())
	require.Equal(t, initialJournal, meta.n.store.JournalLen())
	out, _, err := source.Drive(original, original.GasProvided)
	require.NoError(t, err)
	meta.finalize(mb)
	key, err := meta.o.key(s)
	require.NoError(t, err)
	physical, err := meta.o.heads.key("final", key)
	require.NoError(t, err)
	fixture, evidence := f1EmergencyCanonicalProof(t, meta, 0, physical)
	local := f1EmergencyNew(t, 0, nil, all)
	local.p.context = meta.p.context
	require.NoError(t, local.o.BindReplicaHistory(sp223Ample()))
	tip := fixture.hash(fixture.w.MetaHeaders[len(fixture.w.MetaHeaders)-1])
	lb := local.n.next(false, tip)
	require.NoError(t, local.n.begin(lb))
	raw, err := local.n.mar.Marshal(lb)
	require.NoError(t, err)
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec,
		Reader: fixture.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()},
		Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
	proof := &x46EmergencySourceProof{evidence: evidence}
	ready, err := NewEmergencySCRReadiness(local.o, proof, 1<<20)
	require.NoError(t, err)
	function, err := NewEmergencyHeadFunction(local.o, proof, EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096, MaxEvidence: 1 << 20})
	require.NoError(t, err)
	transfer := out.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0]
	carrier := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: registryDeltaSystemAddress(0), CallType: vmData.AsynchronousCall, GasPrice: original.GasPrice,
		GasLimit: transfer.GasLimit, OriginalTxHash: bytes.Clone(original.CurrentTxHash), OriginalSender: bytes.Clone(payer),
		Data: append(append(bytes.Clone(transfer.Data), transfer.AsyncData...), '@')}
	selected, available, err := ready.Ready(carrier)
	require.NoError(t, err)
	require.True(t, selected)
	require.False(t, available, "the original carrier cannot precede final source proof")
	proof.available = true
	selected, available, err = ready.Ready(carrier)
	require.NoError(t, err)
	require.True(t, selected)
	require.True(t, available)
	for name, change := range map[string]func(*smartContractResult.SmartContractResult){
		"wrong native sender": func(scr *smartContractResult.SmartContractResult) { scr.SndAddr = bytes.Clone(payer) },
		"wrong original hash": func(scr *smartContractResult.SmartContractResult) { scr.OriginalTxHash = nil },
		"zero price":          func(scr *smartContractResult.SmartContractResult) { scr.GasPrice = 0 },
		"invalid locked gas":  func(scr *smartContractResult.SmartContractResult) { scr.Data = append(bytes.Clone(scr.Data), 'g') },
	} {
		t.Run("source SCR "+name, func(t *testing.T) {
			bad := *carrier
			change(&bad)
			chosen, admissible, e := ready.Ready(&bad)
			if name == "wrong native sender" {
				// Sweep S2/S3 (18 Dec): a result from the payer is user-made;
				// it is not selected and takes its ordinary path.
				require.NoError(t, e)
				require.False(t, chosen)
				require.False(t, admissible)
				return
			}
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	for _, field := range []int{1, 2, 3, 4, 5} {
		t.Run("source SCR malformed hex field "+string(rune('0'+field)), func(t *testing.T) {
			bad := *carrier
			parts := bytes.Split(bytes.Clone(carrier.Data), []byte{'@'})
			require.Len(t, parts, 6)
			parts[field] = []byte("zz")
			bad.Data = bytes.Join(parts, []byte{'@'})
			chosen, admissible, e := ready.Ready(&bad)
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	for name, change := range map[string]func(*smartContractResult.SmartContractResult){
		"work exceeds prepaid gas": func(scr *smartContractResult.SmartContractResult) {
			parts := bytes.Split(bytes.Clone(scr.Data), []byte{'@'})
			parts[2] = []byte(hexEncode(binary.BigEndian.AppendUint64(nil, scr.GasLimit+1)))
			scr.Data = bytes.Join(parts, []byte{'@'})
		},
		"delivery disagrees with effect": func(scr *smartContractResult.SmartContractResult) {
			parts := bytes.Split(bytes.Clone(scr.Data), []byte{'@'})
			parts[3] = []byte(hexEncode(bytes.Repeat([]byte{1}, 33)))
			scr.Data = bytes.Join(parts, []byte{'@'})
		},
		"locked gas exceeds prepaid gas": func(scr *smartContractResult.SmartContractResult) {
			parts := bytes.Split(bytes.Clone(scr.Data), []byte{'@'})
			parts[5] = []byte(hexEncode(bytes.Repeat([]byte{0xff}, 8)))
			scr.Data = bytes.Join(parts, []byte{'@'})
		},
	} {
		t.Run("source SCR "+name, func(t *testing.T) {
			bad := *carrier
			change(&bad)
			chosen, admissible, e := ready.Ready(&bad)
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	validSourceEvidence := bytes.Clone(proof.evidence)
	proof.evidence = nil
	selected, available, err = ready.Ready(carrier)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, available)
	proof.evidence = []byte{1}
	selected, available, err = ready.Ready(carrier)
	require.Error(t, err, "the native authority rejects a non-witness")
	require.True(t, selected)
	require.False(t, available)
	proof.evidence = validSourceEvidence
	proof.err = ErrEmergencyHead
	selected, available, err = ready.Ready(carrier)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, available)
	proof.err = nil
	input := sp232Input(t, registryDeltaSystemAddress(0), transfer, "TEST ONLY X46 carrier")
	input.GasPrice = carrier.GasPrice
	input.OriginalTxHash = bytes.Clone(carrier.OriginalTxHash)
	root, journal := local.n.root(), local.n.store.JournalLen()
	wrongSender := *input
	wrongSender.VMInput = input.VMInput
	wrongSender.CallerAddr = bytes.Repeat([]byte{0x46}, len(core.SystemAccountAddress))
	_, err = function.ProcessBuiltinFunction(nil, nil, &wrongSender)
	require.ErrorIs(t, err, ErrEmergencyHead)
	tooLarge := *input
	tooLarge.VMInput = input.VMInput
	tooLarge.Arguments = [][]byte{make([]byte, 4097), input.Arguments[1]}
	_, err = function.ProcessBuiltinFunction(nil, nil, &tooLarge)
	require.ErrorIs(t, err, ErrEmergencyHead)
	badBody := *input
	badBody.VMInput = input.VMInput
	badBody.Arguments = append([][]byte(nil), input.Arguments...)
	badBody.Arguments[0] = []byte("invalid native head frame")
	_, err = function.ProcessBuiltinFunction(nil, nil, &badBody)
	require.ErrorIs(t, err, ErrEmergencyHead)
	fields, err := local.o.codec.unframe(input.Arguments[0], 4)
	require.NoError(t, err)
	fields[0] = []byte("invalid head")
	badBody.Arguments[0], err = local.o.codec.frame(fields...)
	require.NoError(t, err)
	_, err = function.ProcessBuiltinFunction(nil, nil, &badBody)
	require.ErrorIs(t, err, ErrEmergencyHead)
	proof.available = false
	_, err = function.ProcessBuiltinFunction(nil, nil, input)
	require.ErrorIs(t, err, ErrEmergencyHead)
	proof.available = true
	proof.err = ErrEmergencyHead
	_, err = function.ProcessBuiltinFunction(nil, nil, input)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "proof failure follows the native proof's class")
	proof.err = nil
	tooLittleGas := *input
	tooLittleGas.VMInput = input.VMInput
	tooLittleGas.GasProvided = 1
	_, err = function.ProcessBuiltinFunction(nil, nil, &tooLittleGas)
	require.ErrorIs(t, err, ErrCarrierUnderfunded, "the destination must preserve the prepaid gas requirement")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "carrier gas follows the native price's class")
	priced := function.work
	function.work.PerByte = math.MaxUint64
	_, err = function.ProcessBuiltinFunction(nil, nil, input)
	require.ErrorIs(t, err, ErrCarrierUnderfunded, "measured destination work cannot overflow gas")
	function.work = priced
	require.Equal(t, root, local.n.root())
	require.Equal(t, journal, local.n.store.JournalLen())
	stage, err := function.ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, stage.ReturnCode)
	require.Equal(t, []byte(emergencyHeadCarrierFunction), stage.ReturnData[0])
	_, err = local.o.ReadReplicaHistory(s, 1)
	require.ErrorIs(t, err, ErrEmergencyHead)
	local.finalize(lb)
	head, err := local.o.ReadReplicaHistory(s, 1)
	require.NoError(t, err)
	require.False(t, head.Active)
	meta.p.context.Lifecycle = "SETUP_SEALED"
	current, err := reader.CurrentTokenEmergencyHead(s.Token)
	require.NoError(t, err)
	require.Equal(t, &CurrentEmergencyHead{Token: s.Token, Subject: s.Token,
		Scope: EmergencyTokenScope, Active: false, MaskEmpty: true}, current)
	openFence, err := NewSetupTokenEmergencyVerifier(reader)
	require.NoError(t, err)
	require.NoError(t, openFence.VerifyTokenRestrictionInactive(s.Token))
	ackFixture, _ := f1EmergencyCanonicalProof(t, local, core.MetachainShardId, physical)
	first := meta.n.next(false).(*block.MetaBlockV3)
	first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
	meta.n.run(first)
	second := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
	third := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
	ackFixture.metas = []*block.MetaBlockV3{first, second, third}
	ackFixture.rechain(t)
	ab := meta.n.next(false)
	require.NoError(t, meta.n.begin(ab))
	r.reader, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: meta.n.faults, Records: meta.o.codec,
		Reader: ackFixture.reader, Block: meta.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	replicaProof := &x46EmergencyReplicaProof{evidence: sp223Evidence(t, ackFixture.w)}
	_, err = NewEmergencyOutcome(r, replicaProof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 1 << 20, MaxEvidence: 1 << 20})
	require.ErrorIs(t, err, ErrEmergencyHead, "an ACK route must fit its complete admitted work inside prepaid completion gas")
	outcome, err := NewEmergencyOutcome(r, replicaProof, EmergencyIngressWork{Base: 1, PerByte: 1,
		MaxInput: 1 << 14, MaxEvidence: 1 << 14})
	require.NoError(t, err)
	callbackReady, err := NewEmergencyCallbackReadiness(outcome, 1<<20)
	require.NoError(t, err)
	callbackData, err := contexts.AppendAsyncArgumentsToCallbackCallData(hooks.NewVMCryptoHook(),
		[]byte("@00@"+hexEncode(stage.ReturnData[0])+"@"+hexEncode(stage.ReturnData[1])+"@"+
			hexEncode(stage.ReturnData[2])+"@"+hexEncode(stage.ReturnData[3])),
		&vmcommon.AsyncArguments{CallID: append(bytes.Clone(stage.ReturnData[3]), 0), CallerCallID: stage.ReturnData[3]},
		parsers.NewCallArgsParser().ParseArguments)
	require.NoError(t, err)
	callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(0),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack,
		GasPrice: original.GasPrice, GasLimit: stage.GasRemaining, OriginalTxHash: bytes.Clone(original.CurrentTxHash),
		OriginalSender: bytes.Clone(payer), Data: callbackData}
	selected, available, err = callbackReady.Ready(callback)
	require.NoError(t, err)
	require.True(t, selected)
	require.False(t, available, "the callback gas waits for the local final proof")
	replicaProof.available = true
	selected, available, err = callbackReady.Ready(callback)
	require.NoError(t, err)
	require.True(t, selected)
	require.True(t, available)
	for name, change := range map[string]func(*smartContractResult.SmartContractResult){
		"wrong native sender": func(scr *smartContractResult.SmartContractResult) { scr.SndAddr = bytes.Clone(payer) },
		"wrong original hash": func(scr *smartContractResult.SmartContractResult) { scr.OriginalTxHash = nil },
		"zero price":          func(scr *smartContractResult.SmartContractResult) { scr.GasPrice = 0 },
		"wrong callback gas":  func(scr *smartContractResult.SmartContractResult) { scr.GasLimit = 1 << 30 },
	} {
		t.Run("callback SCR "+name, func(t *testing.T) {
			bad := *callback
			change(&bad)
			chosen, admissible, e := callbackReady.Ready(&bad)
			if name == "wrong native sender" {
				// Sweep S2/S3 (18 Dec): a result from the payer is user-made;
				// it is not selected and takes its ordinary path.
				require.NoError(t, e)
				require.False(t, chosen)
				require.False(t, admissible)
				return
			}
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	for _, field := range []int{3, 4, 5, 6, 7, 8, 9} {
		t.Run("callback SCR malformed hex field "+string(rune('0'+field)), func(t *testing.T) {
			bad := *callback
			parts := bytes.Split(bytes.Clone(callback.Data), []byte{'@'})
			require.Len(t, parts, 10)
			parts[field] = []byte("zz")
			bad.Data = bytes.Join(parts, []byte{'@'})
			chosen, admissible, e := callbackReady.Ready(&bad)
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	for name, change := range map[string]func(*smartContractResult.SmartContractResult){
		"changed priced gas": func(scr *smartContractResult.SmartContractResult) { scr.GasPrice = 2 },
		"changed original identity": func(scr *smartContractResult.SmartContractResult) {
			scr.OriginalTxHash = bytes.Repeat([]byte{1}, len(scr.OriginalTxHash))
		},
		"changed original payer": func(scr *smartContractResult.SmartContractResult) {
			scr.OriginalSender = bytes.Repeat([]byte{1}, len(scr.OriginalSender))
		},
		"changed version width": func(scr *smartContractResult.SmartContractResult) {
			parts := bytes.Split(bytes.Clone(scr.Data), []byte{'@'})
			parts[4] = []byte("01")
			scr.Data = bytes.Join(parts, []byte{'@'})
		},
		"absent token history": func(scr *smartContractResult.SmartContractResult) {
			parts := bytes.Split(bytes.Clone(scr.Data), []byte{'@'})
			parts[3] = []byte(hexEncode([]byte("RWA-invalid")))
			scr.Data = bytes.Join(parts, []byte{'@'})
		},
	} {
		t.Run("callback SCR "+name, func(t *testing.T) {
			bad := *callback
			change(&bad)
			chosen, admissible, e := callbackReady.Ready(&bad)
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, chosen)
			require.False(t, admissible)
		})
	}
	validReplicaEvidence := bytes.Clone(replicaProof.evidence)
	replicaProof.evidence = nil
	selected, available, err = callbackReady.Ready(callback)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, available)
	replicaProof.evidence = []byte{1}
	selected, available, err = callbackReady.Ready(callback)
	require.ErrorIs(t, err, ErrEmergencyHead, "the canonical reader rejects a non-witness")
	require.True(t, selected)
	require.False(t, available)
	replicaProof.evidence = validReplicaEvidence
	replicaProof.err = ErrEmergencyHead
	selected, available, err = callbackReady.Ready(callback)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.True(t, selected)
	require.False(t, available)
	replicaProof.err = nil
	arguments := append([][]byte{{byte(vmcommon.Ok)}}, stage.ReturnData...)
	callbackInput := &vmcommon.ContractCallInput{Function: RegistryAcknowledgmentFunctionName, RecipientAddr: bytes.Clone(core.ESDTSCAddress),
		VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(0), CallValue: big.NewInt(0),
			CallType: vmData.AsynchronousCallBack, GasPrice: callback.GasPrice, GasProvided: callback.GasLimit,
			OriginalTxHash: bytes.Clone(callback.OriginalTxHash), OriginalCallerAddr: bytes.Clone(payer), Arguments: arguments}}
	accounts := meta.funding.args.Accounts
	refundCandidate := &registrationCandidate{writer: &RegistryRegistration{state: &protectedState{accounts: accounts}},
		extensions: &dispatchExtensions{emergencyOutcome: outcome}}
	var absentCandidate *registrationCandidate
	_, _, handled, err := absentCandidate.AcknowledgeDRWAEmergencyRefund(accounts, callbackInput)
	require.ErrorIs(t, err, errInvalidMetaContext)
	require.False(t, handled)
	for name, change := range map[string]func(*vmcommon.ContractCallInput){
		"missing callback fields": func(in *vmcommon.ContractCallInput) { in.Arguments = in.Arguments[:2] },
		"wrong original payer":    func(in *vmcommon.ContractCallInput) { in.OriginalCallerAddr = nil },
		"short shard sender":      func(in *vmcommon.ContractCallInput) { in.CallerAddr = nil },
		"out-of-range shard": func(in *vmcommon.ContractCallInput) {
			in.CallerAddr = registryDeltaSystemAddress(3)
		},
	} {
		t.Run("refund "+name, func(t *testing.T) {
			bad := *callbackInput
			bad.VMInput = callbackInput.VMInput
			bad.Arguments = append([][]byte(nil), callbackInput.Arguments...)
			change(&bad)
			_, beneficiary, selected, e := refundCandidate.AcknowledgeDRWAEmergencyRefund(accounts, &bad)
			require.ErrorIs(t, e, ErrEmergencyHead)
			require.True(t, selected)
			require.Empty(t, beneficiary)
		})
	}
	for name, change := range map[string]func(*vmcommon.ContractCallInput){
		"wrong callback sender": func(in *vmcommon.ContractCallInput) { in.CallerAddr = bytes.Clone(payer) },
		"wrong original hash":   func(in *vmcommon.ContractCallInput) { in.OriginalTxHash = nil },
		"wrong gas price":       func(in *vmcommon.ContractCallInput) { in.GasPrice = 2 },
		"wrong token":           func(in *vmcommon.ContractCallInput) { in.Arguments[2] = []byte("RWA-invalid") },
		"wrong effect":          func(in *vmcommon.ContractCallInput) { in.Arguments[4] = make([]byte, len(in.Arguments[4])) },
		"wrong function":        func(in *vmcommon.ContractCallInput) { in.Function = "ordinary" },
	} {
		t.Run("ACK "+name, func(t *testing.T) {
			bad := *callbackInput
			bad.VMInput = callbackInput.VMInput
			bad.Arguments = append([][]byte(nil), callbackInput.Arguments...)
			change(&bad)
			_, e := outcome.Outcome(&bad)
			require.Error(t, e)
		})
	}
	replicaProof.available = false
	_, _, handled, err = refundCandidate.AcknowledgeDRWAEmergencyRefund(accounts, callbackInput)
	require.ErrorIs(t, err, ErrEmergencyProofPending)
	require.True(t, handled)
	_, err = outcome.Outcome(callbackInput)
	require.ErrorIs(t, err, ErrEmergencyProofPending)
	replicaProof.available = true
	replicaProof.err = ErrEmergencyHead
	_, err = outcome.Outcome(callbackInput)
	require.ErrorIs(t, err, ErrEmergencyHead)
	replicaProof.err = nil
	validEvidence := bytes.Clone(replicaProof.evidence)
	replicaProof.evidence = nil
	_, err = outcome.Outcome(callbackInput)
	require.ErrorIs(t, err, ErrEmergencyHead, "an available but empty finality witness cannot settle prepaid gas")
	replicaProof.evidence = validEvidence
	oversized := *callbackInput
	oversized.VMInput = callbackInput.VMInput
	oversized.Arguments = append([][]byte(nil), callbackInput.Arguments...)
	oversized.Arguments[2] = make([]byte, 1<<20)
	beforeOversized, beforeOversizedJournal := meta.n.root(), meta.n.store.JournalLen()
	_, err = outcome.Outcome(&oversized)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, beforeOversized, meta.n.root())
	require.Equal(t, beforeOversizedJournal, meta.n.store.JournalLen())
	expensive := *outcome
	expensive.work.PerByte = 1 << 20
	_, err = expensive.Outcome(callbackInput)
	require.ErrorIs(t, err, ErrCarrierUnderfunded, "measured pre-ACK work must fit the prepaid completion price")
	require.Equal(t, beforeOversized, meta.n.root())
	require.Equal(t, beforeOversizedJournal, meta.n.store.JournalLen())
	custodyKey, err := meta.funding.emergencyReserveKey(stage.ReturnData[3])
	require.NoError(t, err)
	account, err := meta.funding.codec.state.systemAccount()
	require.NoError(t, err)
	checkpoint := meta.n.store.JournalLen()
	require.NoError(t, account.SaveKeyValue(custodyKey, nil))
	require.NoError(t, meta.o.args.Accounts.SaveAccount(account))
	_, err = r.acknowledgeVersion(s, 1, 0, replicaProof.evidence, callback.GasLimit)
	require.ErrorIs(t, err, ErrEmergencyHead, "prepaid ACK cannot use legacy funding without custody")
	require.NoError(t, meta.n.store.RevertToSnapshot(checkpoint))
	baseCustody, err := meta.funding.ReadEmergencyReserve(stage.ReturnData[3])
	require.NoError(t, err)
	for name, change := range map[string]func(*EmergencyGasReserve){
		"wrong price identity": func(state *EmergencyGasReserve) {
			state.PriceIdentity = bytes.Clone(state.PriceIdentity)
			state.PriceIdentity[0] ^= 1
		},
		"wrong prepaid leg gas": func(state *EmergencyGasReserve) { state.LegGas++ },
		"custody ahead of funding": func(state *EmergencyGasReserve) {
			state.Settled = bytes.Clone(state.Settled)
			state.Settled[0] = 1
		},
	} {
		t.Run("custody "+name, func(t *testing.T) {
			state := *baseCustody
			change(&state)
			bad, e := meta.funding.encodeEmergencyReserve(&state)
			require.NoError(t, e)
			mark := meta.n.store.JournalLen()
			stored, e := meta.funding.codec.state.systemAccount()
			require.NoError(t, e)
			require.NoError(t, stored.SaveKeyValue(custodyKey, bad))
			require.NoError(t, meta.o.args.Accounts.SaveAccount(stored))
			_, e = meta.funding.settleEmergencyReserve(stage.ReturnData[3], 0, callback.GasLimit)
			require.ErrorIs(t, e, ErrCarrierFunding)
			require.NoError(t, meta.n.store.RevertToSnapshot(mark))
		})
	}
	completion, beneficiary, handled, err := refundCandidate.AcknowledgeDRWAEmergencyRefund(accounts, callbackInput)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, payer, beneficiary)
	require.Equal(t, uint64(1<<17), completion)
	custody, err := meta.funding.ReadEmergencyReserve(stage.ReturnData[3])
	require.NoError(t, err)
	require.Equal(t, byte(1), custody.Settled[0]&1)
	require.Greater(t, binary.BigEndian.Uint64(custody.Unspent[:8]), uint64(0))
	replayRoot, replayJournal := meta.n.root(), meta.n.store.JournalLen()
	completion, err = outcome.Outcome(callbackInput)
	require.NoError(t, err)
	require.Zero(t, completion, "a repeated proved callback charges no second completion")
	require.Equal(t, replayRoot, meta.n.root())
	require.Equal(t, replayJournal, meta.n.store.JournalLen())
	selected, available, err = callbackReady.Ready(callback)
	require.ErrorIs(t, err, ErrEmergencyHead, "the native gate must not economically refund a replay")
	require.True(t, selected)
	require.False(t, available)
	meta.n.commit(ab)
	_, err = r.ReadPreOpenEffectInventory(s.Token, meta.p.context.CEBEpoch, meta.p.context.CEBHash)
	require.Error(t, err, "the other shards have not applied the first head")
	secondProposal := meta.proposal(s, EmergencyAdd, 1)
	secondOriginal := *original
	secondOriginal.VMInput = original.VMInput
	secondOriginal.CurrentTxHash = meta.o.codec.hasher.Compute("TEST ONLY X46 current original")
	secondOriginal.Arguments = [][]byte{bytes.Clone(secondProposal.Token), []byte(secondProposal.Operation),
		binary.BigEndian.AppendUint64(nil, secondProposal.PreviousVersion), bytes.Clone(secondProposal.PreviousID),
		bytes.Clone(secondProposal.AuthorityVersion), bytes.Clone(secondProposal.Authorization),
		binary.BigEndian.AppendUint64(nil, secondProposal.Mask)}
	mb = meta.n.next(false)
	require.NoError(t, meta.n.begin(mb))
	wrongPredecessor := secondOriginal
	wrongPredecessor.VMInput = secondOriginal.VMInput
	wrongPredecessor.Arguments = append([][]byte(nil), secondOriginal.Arguments...)
	wrongPredecessor.Arguments[2] = binary.BigEndian.AppendUint64(nil, 99)
	beforeRoot, beforeJournal := meta.n.root(), meta.n.store.JournalLen()
	_, _, err = source.Drive(&wrongPredecessor, wrongPredecessor.GasProvided)
	require.Error(t, err)
	require.Equal(t, beforeRoot, meta.n.root())
	require.Equal(t, beforeJournal, meta.n.store.JournalLen())
	secondOutput, _, err := source.Drive(&secondOriginal, secondOriginal.GasProvided)
	require.NoError(t, err)
	meta.finalize(mb)
	active, err := reader.CurrentTokenEmergencyHead(s.Token)
	require.NoError(t, err)
	require.True(t, active.Active)
	require.Error(t, openFence.VerifyTokenRestrictionInactive(s.Token))
	fixture, evidence = f1EmergencyCanonicalProof(t, meta, 0, physical)
	tip = fixture.hash(fixture.w.MetaHeaders[len(fixture.w.MetaHeaders)-1])
	lb = local.n.next(false, tip)
	require.NoError(t, local.n.begin(lb))
	raw, err = local.n.mar.Marshal(lb)
	require.NoError(t, err)
	host, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec,
		Reader: fixture.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()},
		Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
	local.p.context = meta.p.context
	proof.evidence = evidence
	secondTransfer := secondOutput.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0]
	secondCarrier := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: registryDeltaSystemAddress(0), CallType: vmData.AsynchronousCall, GasPrice: secondOriginal.GasPrice,
		GasLimit: secondTransfer.GasLimit, OriginalTxHash: bytes.Clone(secondOriginal.CurrentTxHash), OriginalSender: bytes.Clone(payer),
		Data: append(append(bytes.Clone(secondTransfer.Data), secondTransfer.AsyncData...), '@')}
	selected, available, err = ready.Ready(secondCarrier)
	require.NoError(t, err)
	require.True(t, selected)
	require.True(t, available)
	secondInput := sp232Input(t, registryDeltaSystemAddress(0), secondTransfer, "TEST ONLY X46 current carrier")
	secondInput.GasPrice = secondCarrier.GasPrice
	secondInput.OriginalTxHash = bytes.Clone(secondCarrier.OriginalTxHash)
	_, err = function.ProcessBuiltinFunction(nil, nil, secondInput)
	require.NoError(t, err)
	_, err = local.o.ReadReplicaHistory(s, 2)
	require.ErrorIs(t, err, ErrEmergencyHead)
	local.finalize(lb)
	retained, err := local.o.ReadReplicaHistory(s, 1)
	require.NoError(t, err)
	require.False(t, retained.Active)
	currentLocal, err := local.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, uint64(2), currentLocal.Version)
	require.True(t, currentLocal.Active)
}
