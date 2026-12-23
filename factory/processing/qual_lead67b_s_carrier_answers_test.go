package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// LEAD 67, second part (Lane S, at Claude A's direction; MEASUREMENT, test
// only): the other carrier classes' native answers through processor V2 on
// the real-built-ins world of qual_lead67_s_admin_answer_test.go. For each:
// the driver's call is processed as a transaction through the metachain's
// processor V2, each leg as the result it is through its shard's processor
// V2, and each result a shard sends the metachain through the metachain's
// processor V2 - and it is recorded which reader takes the callback, its code,
// and the gas it consumes.

type qualLEAD67BAnswer struct {
	shard     uint32
	legGas    uint64
	callType  vmData.CallType
	answerGas uint64
	second    string // the callback's second argument: a carrier's reader is selected by it
	code      vmcommon.ReturnCode
	err       error
	consumed  *big.Int
	logs      []string
	results   int
}

type qualLEAD67BWorld struct {
	t      *testing.T
	meta   *qualSP238EAnswerLayer
	shards map[uint32]*qualSP238EAnswerLayer
	of     func([]byte) uint32
	nonce  uint64
	// inShard opens the shard's header evaluation for a leg, when the leg needs one.
	inShard func(shard uint32) func()
	// holdAnswers leaves the shards' answers undelivered (a control).
	holdAnswers bool
}

func qualLEAD67BWorldOver(t *testing.T, lease *qualSP238HLease, shards []*qualSP222Shard) *qualLEAD67BWorld {
	t.Helper()
	meta := lease.node
	builtIns := qualSP225BuiltIns(t, meta.pcf, meta.user).BuiltInFunctionContainer()
	require.NoError(t, drwa.InstallMetachainCarrierNames(builtIns))
	w := &qualLEAD67BWorld{t: t, meta: qualSP238EAnswerNewLayer(t, meta.user, meta.hook, builtIns, lease.shards, meta.system, true),
		shards: map[uint32]*qualSP238EAnswerLayer{}, of: lease.shards.ComputeId, inShard: func(uint32) func() { return func() {} }}
	for i, s := range shards {
		w.shards[uint32(i)] = qualSP238EAnswerNewLayer(t, s.store, s.hook, s.builtIns, s.pcf.bootstrapComponents.ShardCoordinator(), nil, false)
	}
	return w
}

// drive processes the driver's call as a transaction and every leg of carrier
// and every answer it gets, through processor V2 on each node.
func (w *qualLEAD67BWorld) drive(label, carrier string, function string, arguments ...[]byte) []qualLEAD67BAnswer {
	t := w.t
	t.Helper()
	parts := []string{function}
	for _, argument := range arguments {
		parts = append(parts, hex.EncodeToString(argument))
	}
	driver := bytes.Repeat([]byte{7}, 32)
	driver[31] = 0
	tx := &transaction.Transaction{Nonce: w.nonce, Value: big.NewInt(0), SndAddr: driver, RcvAddr: bytes.Clone(core.ESDTSCAddress),
		GasPrice: 1, GasLimit: 1 << 30, Data: []byte(strings.Join(parts, "@"))}
	w.nonce++
	code, err := w.meta.txs.ProcessTransaction(tx)
	results, logs := w.meta.take()
	t.Logf("LEAD67B %s driver %s: code=%v err=%v results=%d logs=%q", label, function, code, err, len(results), qualSP238EAnswerLogs(logs))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "%s: the driver's call", label)
	return w.deliver(label, carrier, results)
}

func (w *qualLEAD67BWorld) deliver(label, carrier string, results []*smartContractResult.SmartContractResult) []qualLEAD67BAnswer {
	t := w.t
	t.Helper()
	var answers []qualLEAD67BAnswer
	for _, leg := range results {
		if !bytes.HasPrefix(leg.Data, []byte(carrier+"@")) {
			t.Logf("LEAD67B %s other result: rcv=%x gas=%d data=%.80q", label, leg.RcvAddr, leg.GasLimit, leg.Data)
			continue
		}
		shard := w.of(leg.RcvAddr)
		layer := w.shards[shard]
		require.NotNil(t, layer, "%s: a leg for shard %d", label, shard)
		end := w.inShard(shard)
		legCode, legErr := layer.scrs.ProcessSmartContractResult(leg)
		end()
		produced, legLogs := layer.take()
		t.Logf("LEAD67B %s leg shard %d: calltype=%d gas=%d code=%v err=%v produced=%d logs=%q", label, shard, leg.CallType, leg.GasLimit, legCode, legErr,
			len(produced), qualSP238EAnswerLogs(legLogs))
		require.NoError(t, legErr)
		require.Equal(t, vmcommon.Ok, legCode, "%s: shard %d applies the leg", label, shard)
		for _, answer := range produced {
			if w.of(answer.RcvAddr) != core.MetachainShardId {
				continue
			}
			a := qualLEAD67BAnswer{shard: shard, legGas: leg.GasLimit, callType: answer.CallType, answerGas: answer.GasLimit}
			if w.holdAnswers {
				answers = append(answers, a)
				continue
			}
			if fields := strings.Split(string(answer.Data), "@"); len(fields) > 2 {
				raw, _ := hex.DecodeString(fields[2])
				a.second = string(raw)
			}
			before := new(big.Int).Set(w.meta.fees.GetAccumulatedFees())
			a.code, a.err = w.meta.scrs.ProcessSmartContractResult(answer)
			after, answerLogs := w.meta.take()
			a.consumed = new(big.Int).Sub(w.meta.fees.GetAccumulatedFees(), before)
			a.logs, a.results = qualSP238EAnswerLogs(answerLogs), len(after)
			t.Logf("LEAD67B %s answer shard %d: calltype=%d gas=%d second=%q code=%v err=%v fatal=%v consumed=%s results=%d logs=%q", label, shard,
				a.callType, a.answerGas, printable(a.second), a.code, a.err, a.err != nil && errors.Is(a.err, vm.ErrDRWAExecution), a.consumed, a.results, a.logs)
			for _, r := range after {
				t.Logf("LEAD67B %s answer shard %d result: rcv=%x gas=%d value=%s data=%.80q", label, shard, r.RcvAddr, r.GasLimit, r.Value, r.Data)
			}
			answers = append(answers, a)
		}
	}
	return answers
}

// refused requires the driver's call to be refused with nothing sent (the
// measured application of an outcome: a leg with its outcome is not sent
// again).
func (w *qualLEAD67BWorld) refused(label, function string, arguments ...[]byte) {
	t := w.t
	t.Helper()
	parts := []string{function}
	for _, argument := range arguments {
		parts = append(parts, hex.EncodeToString(argument))
	}
	driver := bytes.Repeat([]byte{7}, 32)
	driver[31] = 0
	tx := &transaction.Transaction{Nonce: w.nonce, Value: big.NewInt(0), SndAddr: driver, RcvAddr: bytes.Clone(core.ESDTSCAddress),
		GasPrice: 1, GasLimit: 1 << 30, Data: []byte(strings.Join(parts, "@"))}
	w.nonce++
	code, err := w.meta.txs.ProcessTransaction(tx)
	results, logs := w.meta.take()
	sent := 0
	for _, r := range results {
		if w.of(r.RcvAddr) != core.MetachainShardId {
			sent++
		}
	}
	t.Logf("LEAD67B %s again %s: code=%v err=%v sent=%d logs=%q", label, function, code, err, sent, qualSP238EAnswerLogs(logs))
	require.NoError(t, err)
	require.NotEqual(t, vmcommon.Ok, code, "%s: a leg with its outcome is not sent again", label)
	require.Zero(t, sent, "%s: nothing sent", label)
}

func printable(s string) string {
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			return hex.EncodeToString([]byte(s))
		}
	}
	return s
}

// qualLEAD67BTaken requires the answers to be taken by a registered reader:
// an ordinary success, not the ESDT contract's "invalid method to call".
func qualLEAD67BTaken(t *testing.T, label string, answers []qualLEAD67BAnswer, shards int) {
	t.Helper()
	require.Len(t, answers, shards, "%s: one native answer per shard", label)
	for _, a := range answers {
		require.Equal(t, vmData.AsynchronousCallBack, a.callType, "%s: the native async callback", label)
		require.NoError(t, a.err, "%s shard %d", label, a.shard)
		require.Equal(t, vmcommon.Ok, a.code, "%s shard %d: taken and applied (logs %q)", label, a.shard, a.logs)
		for _, line := range a.logs {
			require.False(t, strings.HasPrefix(line, "signalError"), "%s shard %d: not refused: %q", label, a.shard, line)
		}
	}
}

// The registry delta's answer, through V2 (the path's own callbacks are
// composed by hand).
func TestQualLEAD67BTheRegistryDeltaAnswerIsTaken(t *testing.T) {
	const token = "FRESH-abcdef"
	genesis, _ := qualSP238HGenesis(t)
	contractAccount, err := genesis.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	record, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
		TokenName: []byte("FreshToken"), TickerName: []byte("FRESH"), TokenType: []byte(qualSP238HFamilyOf(nil))})
	require.NoError(t, err)
	require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
	require.NoError(t, genesis.SaveAccount(contractAccount))
	_, err = genesis.Commit()
	require.NoError(t, err)
	// Canonical receiving needs the same selected R1 metachain window as the
	// factory-built registry path; the callback-only fixture had none.
	lease := qualSP238HLeaseNewWithFactory(t, genesis, qualSP238HClassifiedR1(t))
	meta, owners := lease.node, lease.owners
	shards := []*qualSP222Shard{qualSP238HShardOf(t, 0), qualSP238HShardOf(t, 1), qualSP238HShardOf(t, 2)}
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
	}
	identity := qualA77Identity(t)
	for _, pcf := range []*processComponentsFactory{meta.pcf, shards[0].pcf, shards[1].pcf, shards[2].pcf} {
		unit, openErr := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
			identity, qualA77IdentityFresh(identity))
		require.NoError(t, openErr)
		t.Cleanup(func() { _ = unit.Close() })
	}
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	qualSP238HPlantBeforeDrivers(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token), qualSP238HFamilyOf(nil))
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, ChainID: []byte("unit-chain"),
		PrevHash: hasher.Compute("synthetic prior metachain block")}
	raw, err := marshaller.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))
	member := binary.BigEndian.AppendUint64([]byte(token), 0)
	_, err = owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, 4000+3*60000)
	require.NoError(t, err)
	require.NoError(t, owners.DRWARegistrationEffects().Withhold(meta.user, []byte(token), 0, nil))
	require.NoError(t, owners.DRWAOpenEffects().Initialize([]byte(token)))

	w := qualLEAD67BWorldOver(t, lease, shards)
	var answers []qualLEAD67BAnswer
	for shard := uint32(0); shard < 3; shard++ {
		answers = append(answers, w.drive("registry delta", drwa.RegistryDeltaFunctionName, drwa.RegistryDeltaRedriveFunctionName,
			[]byte(token), binary.BigEndian.AppendUint32(nil, shard))...)
		acknowledged, ackErr := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
		require.NoError(t, ackErr)
		require.False(t, acknowledged, "shard %d's callback only triggers canonical receiving", shard)
	}
	qualLEAD67BTaken(t, "registry delta", answers, 3)
	funded, err := owners.DRWACarrierFunding().Read(drwa.RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	for leg := uint32(0); leg < 3; leg++ {
		require.False(t, funded.HasOutcome(leg), "leg %d's callback cannot establish a funded receiving outcome", leg)
	}
	qualSP238HCreditCopiedRegistry(t, meta, owners, shards, header, map[string]uint64{token: 0})
	acknowledged, err := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
	require.NoError(t, err)
	require.True(t, acknowledged, "the canonical member and marker proofs credit all shards")
	funded, err = owners.DRWACarrierFunding().Read(drwa.RegistryDeltaCarrierClass, member)
	require.NoError(t, err)
	t.Logf("LEAD67B registry delta funding: outcomes=%x phase=%d", funded.Outcomes, funded.Phase)
	for leg := uint32(0); leg < 3; leg++ {
		require.True(t, funded.HasOutcome(leg), "leg %d's outcome applied by canonical receiving", leg)
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.refused("registry delta", drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, shard))
	}
}

// The bootstrap state's answer, through V2: on the path's end state (its
// bootstrap-state calls applied through the hook, their callbacks never
// delivered), each shard's leg sent again by the driver's redrive.
func TestQualLEAD67BTheBootstrapStateAnswerIsTaken(t *testing.T) {
	reached := qualSP238HPathTo(t, nil)
	w := qualLEAD67BWorldOver(t, reached.lease, reached.shards)
	w.inShard = func(shard uint32) func() {
		_, end, err := qualSP224Evaluate(t, reached.shards[shard].hook, qualSP224Header(shard, 12, 440, 1234567))
		require.NoError(t, err)
		return end
	}
	var answers []qualLEAD67BAnswer
	for shard := uint32(0); shard < 3; shard++ {
		answers = append(answers, w.drive("bootstrap state", drwa.BootstrapStateFunctionName, drwa.BootstrapStateRedriveFunctionName,
			[]byte(reached.token), binary.BigEndian.AppendUint32(nil, shard))...)
	}
	qualLEAD67BTaken(t, "bootstrap state", answers, 3)
	for _, a := range answers {
		require.Equal(t, drwa.BootstrapStateFunctionName, a.second, "the reader named by the answer")
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.refused("bootstrap state", drwa.BootstrapStateRedriveFunctionName, []byte(reached.token), binary.BigEndian.AppendUint32(nil, shard))
	}
}

// The activation state's answer, through V2: the activation by its signed
// original (the activation world's own route), including its initial
// replication funded in that same transaction, then the answers through V2.
func TestQualLEAD67BTheActivationStateAnswerIsTaken(t *testing.T) {
	a := qualSP238HActivationNew(t)
	last, err, outcome := a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.NotEmpty(t, outcome)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
	material := func(name string) []byte { return []byte("synthetic material of " + name) }
	materials := [][]byte{material("manifest")}
	others := append([]drwaBuilders.Reference(nil), a.ceb.Dependencies...)
	frame := drwaBuilders.Frame
	sort.Slice(others, func(i, j int) bool {
		return bytes.Compare(frame(others[i].Kind, others[i].ID, others[i].Version), frame(others[j].Kind, others[j].ID, others[j].Version)) < 0
	})
	for _, other := range others {
		materials = append(materials, material(string(other.Kind)))
	}
	w := qualLEAD67BWorldOver(t, a.reached.lease, a.reached.shards)
	w.inShard = func(shard uint32) func() {
		_, end, evalErr := qualSP224Evaluate(t, a.reached.shards[shard].hook, qualSP224Header(shard, 12, 460, 1234999))
		require.NoError(t, evalErr)
		return end
	}
	answers := w.deliver("activation state", drwa.ActivationStateFunctionName, a.carriers)
	qualLEAD67BTaken(t, "activation state", answers, 3)
	for _, answer := range answers {
		require.Equal(t, drwa.ActivationStateFunctionName, answer.second, "the reader named by the answer")
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.refused("activation state", drwa.ActivationStateRedriveFunctionName,
			append([][]byte{a.token, binary.BigEndian.AppendUint32(nil, shard)}, materials...)...)
	}
	// The control: in a fresh world, with the answers held back, the same
	// redrive is admitted and sends the leg again.
	c := qualSP238HActivationNew(t)
	_, err, _ = c.send()
	require.NoError(t, err)
	control := qualLEAD67BWorldOver(t, c.reached.lease, c.reached.shards)
	control.inShard = func(shard uint32) func() {
		_, end, evalErr := qualSP224Evaluate(t, c.reached.shards[shard].hook, qualSP224Header(shard, 12, 460, 1234999))
		require.NoError(t, evalErr)
		return end
	}
	control.holdAnswers = true
	require.Len(t, control.deliver("activation state control", drwa.ActivationStateFunctionName, c.carriers), 3)
	require.Len(t, control.drive("activation state control", drwa.ActivationStateFunctionName, drwa.ActivationStateRedriveFunctionName,
		append([][]byte{c.token, binary.BigEndian.AppendUint32(nil, 0)}, materials...)...), 1, "control: admitted while the outcome is open")
}

// The setup phase's answer, through V2: after the activation and its
// replication (the activation world's own route), the readiness phase opened
// by the driver through V2.
func TestQualLEAD67BTheSetupPhaseAnswerIsTaken(t *testing.T) {
	a := qualSP238HActivationNew(t)
	a.activateAndReplicate()
	w := qualLEAD67BWorldOver(t, a.reached.lease, a.reached.shards)
	w.inShard = func(shard uint32) func() {
		_, end, evalErr := qualSP224Evaluate(t, a.reached.shards[shard].hook, qualSP224Header(shard, 12, 470, 1235999))
		require.NoError(t, evalErr)
		return end
	}
	answers := w.drive("setup phase", drwa.SetupPhaseFunctionName, drwa.SetupPhaseOpenFunctionName, a.token, []byte("SETUP_READY_ACK"))
	qualLEAD67BTaken(t, "setup phase", answers, 3)
	for _, answer := range answers {
		require.Equal(t, drwa.SetupPhaseFunctionName, answer.second, "the reader named by the answer")
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.refused("setup phase", drwa.SetupPhaseRedriveFunctionName, a.token, []byte("SETUP_READY_ACK"), binary.BigEndian.AppendUint32(nil, shard))
	}
	// The control: in a fresh world, with the answers held back, the same
	// redrive is admitted and sends the leg again.
	c := qualSP238HActivationNew(t)
	c.activateAndReplicate()
	control := qualLEAD67BWorldOver(t, c.reached.lease, c.reached.shards)
	control.inShard = func(shard uint32) func() {
		_, end, evalErr := qualSP224Evaluate(t, c.reached.shards[shard].hook, qualSP224Header(shard, 12, 470, 1235999))
		require.NoError(t, evalErr)
		return end
	}
	control.holdAnswers = true
	require.Len(t, control.drive("setup phase control", drwa.SetupPhaseFunctionName, drwa.SetupPhaseOpenFunctionName, c.token, []byte("SETUP_READY_ACK")), 3)
	require.Len(t, control.drive("setup phase control", drwa.SetupPhaseFunctionName, drwa.SetupPhaseRedriveFunctionName,
		c.token, []byte("SETUP_READY_ACK"), binary.BigEndian.AppendUint32(nil, 0)), 1, "control: admitted while the outcome is open")
}

// The lifecycle seal's answer, through V2: on the sealed setup world (its
// seal legs sent through the lease world, whose results are not forwarded -
// DEFECTS 66 - so no seal leg has its outcome), each shard's leg sent again
// by the driver's redrive.
func TestQualLEAD67BTheLifecycleSealAnswerIsTaken(t *testing.T) {
	f := qualSP238SFactorySealed(t)
	a := f.a
	w := qualLEAD67BWorldOver(t, a.reached.lease, a.reached.shards)
	w.inShard = func(shard uint32) func() {
		_, end, evalErr := qualSP224Evaluate(t, a.reached.shards[shard].hook, qualSP224Header(shard, 12, 480, 1236999))
		require.NoError(t, evalErr)
		return end
	}
	var answers []qualLEAD67BAnswer
	for shard := uint32(0); shard < 3; shard++ {
		answers = append(answers, w.drive("lifecycle seal", drwa.LifecycleSealFunctionName, drwa.LifecycleSealRedriveFunctionName,
			a.token, binary.BigEndian.AppendUint32(nil, shard))...)
	}
	qualLEAD67BTaken(t, "lifecycle seal", answers, 3)
	for _, answer := range answers {
		require.Equal(t, drwa.LifecycleSealFunctionName, answer.second, "the reader named by the answer")
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.refused("lifecycle seal", drwa.LifecycleSealRedriveFunctionName, a.token, binary.BigEndian.AppendUint32(nil, shard))
	}
}
