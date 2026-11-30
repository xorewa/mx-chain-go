package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238SProcessor is the metachain in Lane E's lease world with a token
// Active in SETUP (seeded, as the rows before the setup half leave it: the
// registration records, the installed authority sets, the plane, the Active
// record, the lifecycle record, a real CEB with every dependency, and the
// phases the transition consumes, credited by every shard) and ONE signed
// original transaction: the setup seal or the open. The transaction runs
// through the world's real smart-contract processor, system VM and ESDT
// contract, under its lease, into the product's operation; what the processor
// hands on for the block is read from the processor itself.
type sp238SProcessor struct {
	t     *testing.T
	r     *sp238Registration
	token []byte
	ceb   *sp238CEB
	ops   *SetupOperations
	admin *sp238SAdmin
	// next is the transition of the world's transaction.
	next string
	// names says whether the node holds the metachain's carrier names.
	names bool
	// certificate, when set, alters what the certificate signs.
	certificate func(*sp238SCertificate)
	credited    int
	// driver, when set, makes the world's transaction this driver call
	// (function and arguments after the token) instead of a transition.
	driver  []string
	drivers *SetupDrivers
	// content, when set, writes the transaction's data from the valid call's
	// parts (function, token and certificate frame, the last two in hex).
	content func(function, token, certificate string) string
	// value is the transaction's value.
	value int64
	// plant, original and install are the three parts sp238SProcessorNew
	// builds the world from (prepare sets them); sp238SSeed hands them out.
	plant    func(r *sp238Registration, accounts state.AccountsAdapter)
	original func(r *sp238Registration) []byte
	install  func(r *sp238Registration)
	// without names one source of the open the node does not have: "admin",
	// "supply", "positions" or "fences" (the product has none of them; the
	// world's others are TEST stubs).
	without string
	// limits, when set, are the chain-global budget limits of the world's
	// convergence host and funding owner (default 1000 records, 1 MiB, 100
	// new records per epoch).
	limits *RegistrationResourceLimits
	// pa, when set, rewrites the fields of the Program Administration set's
	// body before anything of the world refers to it (the intent, the
	// installed sets, the certificate): its version (field 2), predecessor
	// version (7) and predecessor hash (8).
	pa func(fields [][]byte)
	// data is the data of the world's transaction, as built.
	data []byte
	// family, when set, is the token family the consumed intent requests (and
	// so the token type of the world's CEB).
	family string
	// prices, when set, are the node's carrier prices.
	prices map[string]CarrierPrice
	// issuer, when set, is the issuer the token's consumed intent names
	// instead of the world's sender: the sender is then not the issuer
	// (owner decision 72 B; SP2-17 S3/O3).
	issuer []byte
	// The metachain owners of the world, for what follows its transaction.
	block     *sp223Block
	funding   *CarrierFunding
	origin    *SetupOrigin
	presenter *PhaseAcknowledgements
}

func sp238SPhaseRecord(binding []byte, credited int) []byte {
	bitmap, entries := []byte{0}, make([][]byte, 3)
	for i := 0; i < credited; i++ {
		bitmap[0] |= 1 << uint(i)
		entries[i] = qualA38Hash([]byte{byte(i), 'e'})
	}
	acks := qualRecordFrame(entries...)
	return qualRecordFrame(binding, []byte("PENDING"), bitmap, acks, qualA38Hash(qualRecordFrame(binding, bitmap, acks)))
}

func sp238SPhaseKey(ceb *sp238CEB, phase string) []byte {
	epoch := qualA38U64(ceb.body.epoch)
	action := qualA38Hash(qualRecordFrame([]byte("SETUP_LIFECYCLE"), ceb.body.token, epoch, ceb.hash))
	return append([]byte(convergencePrefix), qualRecordFrame([]byte("SETUP_LIFECYCLE"), action, []byte(phase), qualRecordFrame(ceb.body.token, epoch, ceb.hash))...)
}

func sp238SProcessorNew(t *testing.T, p *sp238SProcessor) *sp238SProcessor {
	t.Helper()
	p.prepare(t)
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(p.value), certificates: &sp238Certificates{}, intentGas: 5000000}
	sp238WorldFrom(t, base, p.plant, p.original)
	p.install(base)
	return p
}

// sp238SSeed gives another world of this package (Lane T's block world) the
// three parts of this world for the valid seal (next "SETUP_SEALED") or the
// valid open (next "OPEN") under the given chain-global budget limits (nil:
// this world's defaults): plant writes the token's state into the accounts a
// lease world is seeding, with the registration fixture of that world (its
// sender is the issuer and the signer); original returns the unsigned data of
// the operation's transaction, after plant; install puts the setup half's
// owners on the lease world of the registration it is given, as
// sp238SProcessorNew does; phase reads the token's lifecycle record after a
// run. The token is TOKEN-abcdef. The transaction takes the lease route: it
// needs its native validation receipt, as the registration does.
func sp238SSeed(t *testing.T, next string, limits *RegistrationResourceLimits) (plant func(r *sp238Registration, accounts state.AccountsAdapter),
	original func(r *sp238Registration) []byte, install func(r *sp238Registration), phase func() []byte) {
	p := &sp238SProcessor{names: true, next: next, limits: limits}
	p.prepare(t)
	return p.plant, p.original, p.install, func() []byte { return p.lifecycle() }
}

// prepare sets the world's defaults and its three parts: plant, original and
// install.
func (p *sp238SProcessor) prepare(t *testing.T) {
	t.Helper()
	p.t, p.token, p.admin = t, []byte("TOKEN-abcdef"), &sp238SAdmin{}
	if p.next == "" {
		p.next = "SETUP_SEALED"
	}
	if p.credited == 0 {
		p.credited = 3
	}
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	var data []byte
	name := string(p.token)
	p.plant = func(r *sp238Registration, accounts state.AccountsAdapter) {
		ctx, manager := r.ctx, ReservedManagerAddress()
		put := func(key, value []byte) { sp238Put(t, accounts, key, value) }
		if p.pa != nil || p.family != "" || p.issuer != nil {
			if p.pa != nil {
				fields := qualA38Split(ctx.pa.body)
				p.pa(fields)
				ctx.pa.body, ctx.pa.version = qualRecordFrame(fields...), fields[2]
				ctx.pa.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), ctx.pa.body))
			}
			intent := qualA38Split(ctx.intentBody)
			if p.family != "" {
				intent[4] = []byte(p.family)
			}
			if p.issuer != nil {
				intent[1] = bytes.Clone(p.issuer)
				ctx.issuer = bytes.Clone(p.issuer)
			}
			intent[11] = qualRecordFrame(ctx.admission.body, ctx.pa.body)
			intent[12] = qualRecordFrame(ctx.admission.bodyHash, ctx.pa.bodyHash)
			ctx.intentBody = qualRecordFrame(intent...)
			ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
			ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))
		}
		put(append([]byte(registrationIntentPrefix), ctx.intentID...), qualRecordFrame(ctx.intentBody, []byte("CONSUMED"), p.token))
		put(append([]byte(registrationAssociationPrefix), p.token...), qualRecordFrame(p.token, ctx.intentID, ctx.intentHash, ctx.intentBody, manager))
		put(append([]byte(registryMemberKeyPrefix), p.token...), []byte{1})
		put([]byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), bytes.Repeat([]byte{9}, 32)...))
		a := &sp238Activation{t: t}
		put(append([]byte(programmeAuthorityTokenPrefix), p.token...), a.installation(&ctx.admission, &ctx.pa))
		for _, set := range []*registrationApprovalAuthority{&ctx.admission, &ctx.pa} {
			put(append([]byte(programmeAuthoritySetPrefix), set.bodyHash...), set.body)
		}
		// As activation and its replication leave the metachain.
		put(append([]byte(registrationActivationPrefix), p.token...), qualRecordFrame(p.token, ctx.intentID, []byte("Active"), qualA38Hash([]byte("readiness commitment"))))
		codec := sp238CEBCodec(t)
		intent, err := codec.decodeIntentRecord(ctx.intentID, qualRecordFrame(ctx.intentBody, []byte("CONSUMED"), p.token))
		require.NoError(t, err)
		family, err := core.ConvertESDTTypeToUint32(string(intent.body.requestedTokenFamily))
		require.NoError(t, err)
		coord := sp238SCoordinator(t, core.MetachainShardId)
		p.ceb = sp238NewCEB(t, name, 1, string(intent.body.closurePlan), func(b *cebBody) {
			b.tokenType = family
			b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
		})
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: accounts, Marshaller: m, Hasher: h, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		p.ceb.install(t, gate, -1)
		commitment := p.ceb.commitment(t)
		ready := sp238SBinding(p.ceb, "SETUP_READY_ACK", "SETUP", "", commitment)
		if p.driver != nil {
			// SETUP, and no phase opened yet.
			put(sp238SLifecycleKey(name), sp238SLifecycle(name, 1, "SETUP"))
		} else if p.next == "SETUP_SEALED" {
			put(sp238SLifecycleKey(name), sp238SLifecycle(name, 1, "SETUP"))
			put(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK"), sp238SPhaseRecord(ready, p.credited))
		} else {
			put(sp238SLifecycleKey(name), sp238SLifecycle(name, 1, "SETUP_SEALED"))
			put(sp238SPhaseKey(p.ceb, "SETUP_SEALED"), sp238SPhaseRecord(sp238SBinding(p.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", commitment), p.credited))
			put(sp238SPhaseKey(p.ceb, "DRWAQuiescenceAck"), sp238SPhaseRecord(sp238SBinding(p.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", commitment), 3))
		}
		// The metachain's accumulator of the token, empty, as registration
		// creates it (registryRegistration.go, r.open.Initialize): the seal
		// reads it too (DEFECTS 54).
		put(append([]byte(openEffectsPrefix), qualRecordFrame(p.token)...), qualRecordFrame([]byte(openEffectsTag), p.token, make([]byte, 8), make([]byte, 32)))
		c := sp238SCertificate{use: scopedSetupSeal, role: "Program Administration Authority", transition: p.next, kind: "approval", token: p.token,
			cebHash: p.ceb.hash, epoch: 1, notBefore: 950, until: 1040, signers: []int{0, 2, 4}, roster: "PROGRAM_ADMINISTRATION"}
		function := vm.DRWASetupSealFunction
		if p.next == "OPEN" {
			c.use, function = scopedSetupOpen, vm.DRWASetupOpenFunction
		}
		c.set = ctx.pa
		if p.certificate != nil {
			p.certificate(&c)
		}
		data = []byte(function + "@" + hexEncode(p.token) + "@" + hexEncode(sp238SCertificateFrame(ctx, r.keys, c)))
		if p.driver != nil {
			function = p.driver[0]
			data = []byte(p.driver[0] + "@" + hexEncode(p.token))
			for _, argument := range p.driver[1:] {
				data = append(data, []byte("@"+hexEncode([]byte(argument)))...)
			}
		}
		if p.content != nil {
			data = []byte(p.content(function, hexEncode(p.token), hexEncode(sp238SCertificateFrame(ctx, r.keys, c))))
		}
	}
	p.original = func(*sp238Registration) []byte { p.data = data; return data }
	p.install = func(r *sp238Registration) {
		p.installOn(r, m, h)
	}
}

// installOn builds the node's owners of the setup half over the lease world
// of r, as a factory would build them.
func (p *sp238SProcessor) installOn(r *sp238Registration, m marshal.Marshalizer, h hashing.Hasher) {
	t := p.t
	t.Helper()
	p.r = r
	ingress := p.r.install()
	store := p.r.w.store
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	fixture := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	block := &sp223Block{epoch: p.r.w.header.Epoch, hash: fixture.bHash, header: fixture.w.Consumer}
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	if p.limits != nil {
		limits = *p.limits
	}
	if p.prices == nil {
		p.prices = sp238SPrices
	}
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(p.prices)})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: h, Block: block, Prices: prices, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	seal, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: store, Marshaller: m, Hasher: h, Funding: funding, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	codec, err := newRegistrationRecords(store, m, h, 4096)
	require.NoError(t, err)
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: fixture.reader, Block: block, Limits: limits,
		EvidenceBytes: 1 << 20, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilySetup: seal}})
	require.NoError(t, err)
	origin, err := NewSetupOrigin(ArgsSetupOrigin{Seal: seal, Funding: funding, Host: host, AmountBytes: 32})
	require.NoError(t, err)
	p.ops, err = NewSetupOperations(ArgsSetupOperations{Origin: origin, Registration: ingress, Coordinator: sp238SCoordinator(t, core.MetachainShardId)})
	require.NoError(t, err)
	if p.without != "admin" {
		require.NoError(t, p.ops.SetAdminStateVerifier(p.admin))
	}
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, p.ops.SetOpenEffects(effects))
	require.NoError(t, p.ops.SetEmergencyHead(&sp238SEmergency{}))
	// The open's two state sources, as TEST stubs: no product code provides
	// them (tracker row SP2-49). p.without leaves one source out.
	if p.without != "supply" {
		require.NoError(t, p.ops.SetSupplyStateVerifier(&sp238SSupply{}))
	}
	if p.without != "positions" {
		require.NoError(t, p.ops.SetPositionTrackingVerifier(&sp238SPositions{}))
	}
	// The open's fourth predicate, "no prohibited owner/fence" (DEFECTS 55):
	// a TEST stub; no product source exists.
	if p.without != "fences" {
		require.NoError(t, p.ops.SetOpenFenceVerifier(&sp238SFences{}))
	}
	p.r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{vm.DRWASetupSealFunction: p.ops.Seal, vm.DRWASetupOpenFunction: p.ops.Open}}
	// The setup half's driver operations and callback readers, as the factory
	// registers them on the dispatch.
	p.drivers, err = NewSetupDrivers(origin)
	require.NoError(t, err)
	// The drivers' time source is the node's: the world's hook.
	require.NoError(t, p.drivers.SetHeaderTimeSource(p.r.w.hook))
	// The node's presenter of acknowledgements with the three setup phases,
	// served by the presenter's own driver operation (its bootstrap producer
	// is not part of this world: only DRWAAcknowledgePhase is registered).
	p.block, p.funding, p.origin = block, funding, origin
	p.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096, Shards: 3, Host: host})
	require.NoError(t, err)
	for _, phase := range SetupPhaseNames() {
		source, check, phaseErr := origin.Phase(phase)
		require.NoError(t, phaseErr)
		require.NoError(t, p.presenter.SetPhase(ConvergenceFamilySetup, phase, source, check))
	}
	phaseDrivers, err := NewPhaseDrivers(&BootstrapStateOrigin{}, p.presenter)
	require.NoError(t, err)
	// The acknowledgement is refused until it has its price (a synthetic
	// value here, entry 59-A); every presentation is charged it.
	require.NoError(t, phaseDrivers.SetAcknowledgePrice(1000))
	// The presenter's drivers take the node's time source, as the setup
	// drivers do: without it every acknowledgement is refused.
	require.NoError(t, phaseDrivers.SetHeaderTimeSource(p.r.w.hook))
	p.r.w.candidate.extensions = &dispatchExtensions{
		drivers: map[string]DriverOperation{SetupPhaseOpenFunctionName: p.drivers.Drive, SetupPhaseRedriveFunctionName: p.drivers.Drive,
			LifecycleSealRedriveFunctionName: p.drivers.Drive, PhaseAcknowledgeFunctionName: phaseDrivers.Drive},
		outcomes: map[string]CarrierOutcomeReader{SetupPhaseFunctionName: p.drivers.Outcome, LifecycleSealFunctionName: p.drivers.Outcome}}
	if p.names {
		require.NoError(t, InstallMetachainCarrierNames(p.r.w.builtIns))
	}
}

// runOrdinary runs the world's transaction data as a transaction of any
// account on the ordinary route of the processor — no receipt, no lease —
// which is the route a driver transaction takes on a node (only the
// lease-bound function names require a native validation receipt). The
// world's own transaction is not run.
func (p *sp238SProcessor) runOrdinary() (vmcommon.ReturnCode, error) {
	p.t.Helper()
	w := p.r.w
	w.confirmEpoch()
	return w.processor.ExecuteSmartContractTransaction(&nativeTx.Transaction{Nonce: w.tx.Nonce + 1, Value: big.NewInt(p.value),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), SndAddr: bytes.Repeat([]byte{0x5d}, 32), GasPrice: w.tx.GasPrice, GasLimit: 60_000_000,
		Data: bytes.Clone(p.data), ChainID: w.tx.ChainID, Version: w.tx.Version}, nil, w.target(p.t))
}

// requireProcessorV2 probes which smart-contract processor of the world's
// proxy executed the transaction: the proxy's selected version after the
// run, read from the proxy itself (0 is version 1, 1 is version 2). Version 1
// builds a carrier result differently, so a test of what leaves the
// processor says which one it ran on.
func (p *sp238SProcessor) requireProcessorV2() {
	p.t.Helper()
	proxy := reflect.ValueOf(p.r.w.processor)
	require.Equal(p.t, reflect.Ptr, proxy.Kind())
	selected := proxy.Elem().FieldByName("configuredProcessor")
	require.True(p.t, selected.IsValid(), "the proxy's selected version")
	require.EqualValues(p.t, 1, selected.Uint(), "the transaction ran on smart-contract processor version 2")
}

func (p *sp238SProcessor) lifecycle() []byte { return p.r.system(sp238SLifecycleKey(string(p.token))) }

// legs returns the results the processor handed on that are calls to the
// execution shards' system account addresses, by shard.
func (p *sp238SProcessor) legs() map[uint32]*smartContractResult.SmartContractResult {
	out := map[uint32]*smartContractResult.SmartContractResult{}
	for _, result := range p.r.w.results() {
		scr, isResult := result.(*smartContractResult.SmartContractResult)
		if !isResult {
			continue
		}
		for shard := uint32(0); shard < 3; shard++ {
			if bytes.Equal(scr.RcvAddr, registryDeltaSystemAddress(shard)) {
				out[shard] = scr
			}
		}
	}
	return out
}

// The setup seal from its signed original transaction, through the real
// processor, system VM and ESDT contract, under the lease: the lifecycle
// record is SETUP_SEALED, and the processor hands on, for every execution
// shard, the seal's call with its phase binding and its gas (DEFECTS 23: the
// assertion is on what the processor hands on, not on the VM's output).
func TestQualSP238SSealFromTheOriginalTransactionLeavesTheProcessor(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true})
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	p.requireProcessorV2()
	name := string(p.token)
	require.Equal(t, sp238SLifecycle(name, 1, "SETUP_SEALED"), p.lifecycle())
	sealed := sp238SBinding(p.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", p.ceb.commitment(t))
	legs := p.legs()
	require.Len(t, legs, 3, "one seal call per execution shard left the processor")
	want := "DRWALifecycleSeal@" + hexEncode(p.token) + "@0000000000000001@" + hexEncode([]byte("SETUP_SEALED")) + "@" + hexEncode(sealed)
	for shard, leg := range legs {
		require.Equal(t, core.ESDTSCAddress, leg.SndAddr, "shard %d", shard)
		require.True(t, bytes.HasPrefix(leg.Data, []byte(want)), "shard %d: %s", shard, leg.Data)
		require.Zero(t, leg.Value.Sign())
		require.NotZero(t, leg.GasLimit, "a call without gas is applied and never answered")
		require.Equal(t, legs[0].GasLimit, leg.GasLimit)
	}
	// The seal's phase exists for the acknowledgements to come, and the
	// readiness phase is complete.
	require.NotEmpty(t, p.r.system(sp238SPhaseKey(p.ceb, "SETUP_SEALED")))
	require.Equal(t, []byte("COMPLETE"), sp226Split(p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK")))[1])
}

// The open from its signed original transaction: OPEN is written and its
// replication leaves the processor for every execution shard.
func TestQualSP238SOpenFromTheOriginalTransactionLeavesTheProcessor(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "OPEN"})
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, sp238SLifecycle(string(p.token), 1, "OPEN"), p.lifecycle())
	legs := p.legs()
	require.Len(t, legs, 3)
	want := "DRWALifecycleSeal@" + hexEncode(p.token) + "@0000000000000001@" + hexEncode([]byte("OPEN"))
	for shard, leg := range legs {
		require.True(t, bytes.HasPrefix(leg.Data, []byte(want)), "shard %d: %s", shard, leg.Data)
		require.NotZero(t, leg.GasLimit)
	}
}

// Refusals through the same path: the transaction is processed, the call
// fails as a native user error, the lifecycle record is as it was and nothing
// leaves the processor for a shard.
func TestQualSP238SSealAndOpenRefusalsThroughTheProcessor(t *testing.T) {
	for label, p := range map[string]*sp238SProcessor{
		"a seal with two of three shards ready":      {names: true, credited: 2},
		"a seal whose certificate is the open's":     {names: true, certificate: func(c *sp238SCertificate) { c.use, c.transition = scopedSetupOpen, "OPEN" }},
		"a seal signed by two of five":               {names: true, certificate: func(c *sp238SCertificate) { c.signers = []int{0, 2} }},
		"a seal with a certificate that has expired": {names: true, certificate: func(c *sp238SCertificate) { c.notBefore, c.until = 900, 990 }},
		"an open with two of three shards sealed":    {names: true, next: "OPEN", credited: 2},
		"an open whose certificate is the seal's":    {names: true, next: "OPEN", certificate: func(c *sp238SCertificate) { c.use, c.transition = scopedSetupSeal, "SETUP_SEALED" }},
	} {
		t.Run(label, func(t *testing.T) {
			p = sp238SProcessorNew(t, p)
			before := p.lifecycle()
			code, err := p.r.run()
			// An ordinary refused call: a user error of the transaction, not
			// a failure of the node's DRWA execution.
			require.NoError(t, err)
			require.Equal(t, vmcommon.UserError, code)
			require.Equal(t, before, p.lifecycle())
			require.Empty(t, p.legs())
		})
	}
}

// The driver call that opens the readiness phase, as an ordinary transaction
// of any account through the real processor, system VM and ESDT contract,
// reaching the setup half's owner through the dispatch's registration point:
// the phase record exists, and the processor hands on, for every execution
// shard, the setup phase call with the phase's binding and its gas. A shard's
// callback of that call is then read through the same dispatch by the
// carrier's name and applied to its leg. Without the carrier names on the
// node the legs do not leave the processor (DEFECTS 23).
func TestQualSP238SOpenSetupPhaseFromATransactionLeavesTheProcessor(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{"DRWAOpenSetupPhase", "SETUP_READY_ACK"}})
	code, err := p.runOrdinary()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	p.requireProcessorV2()
	ready := sp238SBinding(p.ceb, "SETUP_READY_ACK", "SETUP", "", p.ceb.commitment(t))
	require.NotEmpty(t, p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK")), "the phase is opened")
	require.Equal(t, sp238SLifecycle(string(p.token), 1, "SETUP"), p.lifecycle(), "opening a phase changes no lifecycle state")
	legs := p.legs()
	require.Len(t, legs, 3, "one setup phase call per execution shard left the processor")
	want := "DRWASetupPhase@" + hexEncode(p.token) + "@0000000000000001@" + hexEncode([]byte("SETUP_READY_ACK")) + "@" + hexEncode(ready)
	for shard, leg := range legs {
		require.Equal(t, core.ESDTSCAddress, leg.SndAddr, "shard %d", shard)
		require.True(t, bytes.HasPrefix(leg.Data, []byte(want)), "shard %d: %s", shard, leg.Data)
		require.NotZero(t, leg.GasLimit)
	}

	// The callback of shard 1's call, through the dispatch: selected by the
	// carrier's name, applied to the leg once.
	callback := sp237Callback(1, &vmcommon.VMOutput{GasRemaining: 500,
		ReturnData: [][]byte{[]byte("DRWASetupPhase"), p.token, {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}})
	candidate := p.r.w.candidate
	completion, err := candidate.AcknowledgeDRWARegistryDelta(candidate.writer.state.accounts, callback)
	require.NoError(t, err)
	require.Equal(t, uint64(30), completion, "the retained completion entry")

	// A node without the carrier names: the call succeeds and nothing leaves.
	bare := sp238SProcessorNew(t, &sp238SProcessor{driver: []string{"DRWAOpenSetupPhase", "SETUP_READY_ACK"}})
	code, err = bare.runOrdinary()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Empty(t, bare.legs(), "without the metachain's carrier names the legs are dropped before they leave the node")

	// Refusals of the driver call through the same path: a user error, no
	// phase, nothing handed on.
	for label, driver := range map[string][]string{
		"quiescence before the seal":            {"DRWAOpenSetupPhase", "DRWAQuiescenceAck"},
		"the seal's phase":                      {"DRWAOpenSetupPhase", "SETUP_SEALED"},
		"a redrive of a phase that is not open": {"DRWARedriveSetupPhase", "SETUP_READY_ACK", string([]byte{0, 0, 0, 1})},
		"a seal redrive in SETUP":               {"DRWARedriveLifecycleSeal", string([]byte{0, 0, 0, 1})},
	} {
		refused := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: driver})
		code, err = refused.runOrdinary()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, refused.legs(), label)
		require.Empty(t, refused.r.system(sp238SPhaseKey(refused.ceb, "SETUP_READY_ACK")), label)
	}
}

// DEFECTS 24a, the standing sweep for the setup half's operations (owner
// decision entry 77, point 2, option A: "no transaction content may produce
// it; every deterministic refusal becomes an ordinary denial; a standing
// sweep test per lease-bound operation that fails if the fatal error
// appears"): no content of a natively valid transaction to the ESDT system
// contract naming the seal, the open or one of the three setup driver
// operations ends in the fatal class (vm.ErrDRWAExecution), which fails its
// destination miniblock on every node. Each case is one transaction through
// the real processor on a node with all five installed, over a token in the
// state the valid call would succeed in. The outcome must be a denial: a
// user error with no error, or the not-executable result; nothing is written
// to the token's lifecycle and nothing is handed on.
func TestQualSP238SNoTransactionContentEndsInTheFatalClass(t *testing.T) {
	long := strings.Repeat("ab", 3000)
	otherToken := hexEncode([]byte("OTHER-abcdef"))
	// The form shapes of Lane E's sweep, for every function.
	shapes := map[string]func(f, token, cert string) string{
		"no arguments":                  func(f, _, _ string) string { return f },
		"a trailing separator":          func(f, _, _ string) string { return f + "@" },
		"two empty arguments":           func(f, _, _ string) string { return f + "@@" },
		"three empty arguments":         func(f, _, _ string) string { return f + "@@@" },
		"one byte":                      func(f, _, _ string) string { return f + "@00" },
		"two bytes":                     func(f, _, _ string) string { return f + "@00@01" },
		"three bytes":                   func(f, _, _ string) string { return f + "@00@01@02" },
		"four arguments":                func(f, _, _ string) string { return f + "@00@01@02@03" },
		"twelve arguments":              func(f, _, _ string) string { return f + "@00@01@02@03@04@05@06@07@08@09@0a@0b" },
		"an odd number of digits":       func(f, _, _ string) string { return f + "@0" },
		"an argument that is not hex":   func(f, _, _ string) string { return f + "@zz@00@01" },
		"an upper-case argument":        func(f, _, _ string) string { return f + "@AB@CD@EF" },
		"a long first argument":         func(f, _, _ string) string { return f + "@" + long },
		"three long arguments":          func(f, _, _ string) string { return f + "@" + long + "@" + long + "@" + long },
		"a second function in the data": func(f, _, _ string) string { return f + "@00@" + hexEncode([]byte("DRWARegisterToken")) },
		"a space after the function":    func(f, _, _ string) string { return f + " @00@01@02" },
		"the function name in lower case": func(f, token, cert string) string {
			return strings.ToLower(f) + "@" + token + "@" + cert
		},
		// Content over the valid call's own parts.
		"the token alone":                  func(f, token, _ string) string { return f + "@" + token },
		"the token and an empty argument":  func(f, token, _ string) string { return f + "@" + token + "@" },
		"the token and one byte":           func(f, token, _ string) string { return f + "@" + token + "@00" },
		"the token and a long argument":    func(f, token, _ string) string { return f + "@" + token + "@" + long },
		"the token twice":                  func(f, token, _ string) string { return f + "@" + token + "@" + token },
		"another token, the valid rest":    func(f, _, cert string) string { return f + "@" + otherToken + "@" + cert },
		"no token, the valid rest":         func(f, _, cert string) string { return f + "@@" + cert },
		"the valid rest first":             func(f, token, cert string) string { return f + "@" + cert + "@" + token },
		"the valid call and one more":      func(f, token, cert string) string { return f + "@" + token + "@" + cert + "@00" },
		"the valid rest cut by one byte":   func(f, token, cert string) string { return f + "@" + token + "@" + cert[:len(cert)-2] },
		"the valid rest cut to half":       func(f, token, cert string) string { return f + "@" + token + "@" + cert[:len(cert)/4*2] },
		"the valid rest, last byte other":  func(f, token, cert string) string { return f + "@" + token + "@" + cert[:len(cert)-2] + "5a" },
		"the valid rest, first byte other": func(f, token, cert string) string { return f + "@" + token + "@5a" + cert[2:] },
		"the valid rest twice":             func(f, token, cert string) string { return f + "@" + token + "@" + cert + cert },
		"a token that is no identifier":    func(f, _, cert string) string { return f + "@" + hexEncode([]byte("token")) + "@" + cert },
	}
	// What each world's valid call is; the sweep replaces its content.
	worlds := map[string]func() *sp238SProcessor{
		vm.DRWASetupSealFunction: func() *sp238SProcessor { return &sp238SProcessor{names: true} },
		vm.DRWASetupOpenFunction: func() *sp238SProcessor { return &sp238SProcessor{names: true, next: "OPEN"} },
		SetupPhaseOpenFunctionName: func() *sp238SProcessor {
			return &sp238SProcessor{names: true, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}}
		},
		SetupPhaseRedriveFunctionName: func() *sp238SProcessor {
			return &sp238SProcessor{names: true, driver: []string{SetupPhaseRedriveFunctionName, "SETUP_READY_ACK", string([]byte{0, 0, 0, 1})}}
		},
		LifecycleSealRedriveFunctionName: func() *sp238SProcessor {
			return &sp238SProcessor{names: true, driver: []string{LifecycleSealRedriveFunctionName, string([]byte{0, 0, 0, 1})}}
		},
	}
	require.Len(t, worlds, 5)
	// The room left in the chain-global retained-record budget is state the
	// transaction does not choose (DEFECTS item 37): every content is run
	// with the world's ample budget and with a budget too small on each of
	// its three axes for anything the five operations retain.
	budgets := map[string]*RegistrationResourceLimits{
		"ample budget":          nil,
		"one record":            {Records: 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		"300 retained bytes":    {Records: 1000, RetainedBytes: 300, NewRecordsPerEpoch: 100},
		"one new record a time": {Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 1},
	}
	cases, outcomes := 0, map[string]int{}
	for budget, limits := range budgets {
		for function, world := range worlds {
			for shape, content := range shapes {
				for _, value := range []int64{0, 1, 1000} {
					label := fmt.Sprintf("%s / %s / value %d / %s", function, shape, value, budget)
					// One subtest per case (DEFECTS 79): its world is built from
					// the subtest's t, so the world's cleanups run when the case
					// ends; the assertions are the same for every case.
					t.Run(fmt.Sprintf("%s|%s|value %d|%s", function, shape, value, budget), func(t *testing.T) {
						p := world()
						p.content, p.value, p.limits = content, value, limits
						p = sp238SProcessorNew(t, p)
						before := p.lifecycle()
						// The seal and the open are lease-bound: the world's own
						// transaction through the lease. The three drivers are not:
						// the ordinary route, as on a node.
						run := p.r.run
						if p.driver != nil {
							run = p.runOrdinary
						}
						code, err := run()
						cases++
						outcomes[fmt.Sprintf("%s: code %s, error %v", function, code, err)]++
						assert.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
						assert.NotEqual(t, vmcommon.Ok, code, label)
						assert.NotEqual(t, vmcommon.ExecutionFailed, code, label)
						if err != nil {
							assert.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
						}
						assert.Equal(t, before, p.lifecycle(), label)
						assert.Empty(t, p.legs(), label)
					})
				}
			}
		}
	}
	require.Equal(t, 5*len(shapes)*3*len(budgets), cases)
	for outcome, count := range outcomes {
		t.Logf("%d cases — %s", count, outcome)
	}

	// The valid call with a value: the only difference from the call that
	// succeeds is the value, and it is a denial too — under every budget.
	for function, world := range worlds {
		if function == SetupPhaseRedriveFunctionName || function == LifecycleSealRedriveFunctionName {
			continue
		}
		for budget, limits := range budgets {
			t.Run(fmt.Sprintf("valid call with a value|%s|%s", function, budget), func(t *testing.T) {
				p := world()
				p.value, p.limits = 1, limits
				p = sp238SProcessorNew(t, p)
				run := p.r.run
				if p.driver != nil {
					run = p.runOrdinary
				}
				code, err := run()
				assert.NotErrorIs(t, err, vm.ErrDRWAExecution, function+" / "+budget)
				assert.NotEqual(t, vmcommon.Ok, code, function+" / "+budget)
				assert.NotEqual(t, vmcommon.ExecutionFailed, code, function+" / "+budget)
			})
		}
	}
}

// The same rule for the one content of a valid call that is not its data:
// its gas. A valid seal, open or driver call whose gas does not cover the
// carrier it must fund (here: the node's price above the call's gas, which
// is the same condition as a sender's lower gas limit) is a denial, not the
// fatal class.
func TestQualSP238SAValidCallWithoutTheCarriersGasIsADenial(t *testing.T) {
	dear := map[string]CarrierPrice{}
	for class, price := range sp238SPrices {
		price.Source = 1 << 40
		dear[class] = price
	}
	for label, p := range map[string]*sp238SProcessor{
		"the seal":            {names: true, prices: dear},
		"the open":            {names: true, next: "OPEN", prices: dear},
		"the phase's opening": {names: true, prices: dear, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}},
	} {
		p = sp238SProcessorNew(t, p)
		before := p.lifecycle()
		run := p.r.run
		if p.driver != nil {
			// A driver transaction takes the ordinary route.
			run = p.runOrdinary
		}
		code, err := run()
		t.Logf("%s: code %s, error %v", label, code, err)
		assert.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		assert.NotEqual(t, vmcommon.Ok, code, label)
		assert.NotEqual(t, vmcommon.ExecutionFailed, code, label)
		if err != nil {
			assert.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
		}
		assert.Equal(t, before, p.lifecycle(), label)
		assert.Empty(t, p.legs(), label)
	}
}

// The boundary of the same condition, found and not assumed: the largest
// source price at which the valid seal and the valid open still succeed is
// searched for; one unit above it the call is a denial — never the fatal
// class on either side, and at no price in between.
func TestQualSP238STheCarriersGasBoundaryIsADenialNotAFailure(t *testing.T) {
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		run := func(source uint64) (vmcommon.ReturnCode, error) {
			prices := map[string]CarrierPrice{}
			for class, price := range sp238SPrices {
				price.Source = source
				prices[class] = price
			}
			p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next, prices: prices})
			code, err := p.r.run()
			require.NotErrorIs(t, err, vm.ErrDRWAExecution, "%s at source price %d", next, source)
			require.NotEqual(t, vmcommon.ExecutionFailed, code, "%s at source price %d", next, source)
			require.NoError(t, err, "%s at source price %d", next, source)
			return code, err
		}
		low, high := uint64(100), uint64(60000000)
		code, _ := run(low)
		require.Equal(t, vmcommon.Ok, code)
		code, _ = run(high)
		require.Equal(t, vmcommon.UserError, code)
		for high-low > 1 {
			middle := low + (high-low)/2
			if code, _ = run(middle); code == vmcommon.Ok {
				low = middle
			} else {
				require.Equal(t, vmcommon.UserError, code)
				high = middle
			}
		}
		t.Logf("%s: the valid call succeeds up to source price %d and is denied from %d", next, low, high)
		for _, source := range []uint64{low - 1, low, high, high + 1} {
			code, _ = run(source)
			require.Equal(t, source <= low, code == vmcommon.Ok, "%s at source price %d", next, source)
		}
	}
}

// ONE RUN of a setup phase, from the driver transaction to credited shards
// (SP2-38). Every metachain step is a transaction or a result through the
// world's real processor, system VM and ESDT contract; every shard step is
// the product's shard owner on the shard's own state:
//
//  1. the transaction DRWAOpenSetupPhase opens the readiness phase and the
//     processor hands on one DRWASetupPhase call per execution shard;
//  2. each shard's setup owner executes exactly the call the processor handed
//     on (less the processor's own three arguments, as the destination's
//     processor removes them): it initializes, writes its readiness state item
//     and acknowledges, and its block becomes final;
//  3. each shard's callback, built from what the shard's function returned,
//     is processed as a callback result by the metachain's processor and
//     gives its leg its one outcome; no shard is credited by a callback;
//  4. each shard is credited by the transaction DRWAAcknowledgePhase of any
//     account, carrying canonical-final evidence of the shard's two items;
//  5. the phase is fully acknowledged: the state in which the seal's own
//     transaction (tested from that state above) is admitted.
//
// What joins the two sides here is the test, not a network: the call is
// carried from the metachain's processor to the shard's function, and the
// callback's bytes are composed from the shard's return data, by hand.
func TestQualSP238SOneRunFromTheDriverTransactionToCreditedShards(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}})
	w := p.r.w
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	p.requireProcessorV2()
	legs := p.legs()
	require.Len(t, legs, 3)
	ready := sp238SBinding(p.ceb, "SETUP_READY_ACK", "SETUP", "", p.ceb.commitment(t))
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)

	// 2. The shards.
	side := &sp238SSetupMeta{t: t, ceb: p.ceb}
	var shards []*sp238SSetupShard
	var asynchronous []*vmcommon.AsyncArguments
	for id := uint32(0); id < 3; id++ {
		leg := legs[id]
		require.Equal(t, vmData.AsynchronousCall, leg.CallType, "shard %d", id)
		// What the processor (version 2) added to the producer's call: the
		// two arguments of an asynchronous call (the call's identifier, 33
		// bytes, and its caller's, 32 bytes) and the locked gas, here empty.
		// The destination's processor removes exactly these three before the
		// function sees its arguments; the test removes them the same way,
		// and what is left must be the producer's own call, byte for byte.
		parts := strings.Split(string(leg.Data), "@")
		// DEFECTS 80 (format only): the producer's call now ends with the
		// retained destination work limit, so it is five arguments and every
		// later part moves by one.
		require.Len(t, parts, 9, "function, five arguments (the limit last), two asynchronous-call arguments, the locked gas")
		require.Empty(t, parts[8], "the locked gas, empty")
		require.Len(t, parts[6], 66)
		require.Len(t, parts[7], 64)
		require.True(t, strings.HasPrefix(parts[6], parts[7]), "the call's identifier extends its caller's")
		require.Equal(t, hexEncode(binary.BigEndian.AppendUint64(nil, sp238SPrices[SetupPhaseCarrierClass].Destination)), parts[5], "the retained destination work, last")
		own, admitErr := p.origin.admit(&vmcommon.VMOutput{}, p.token, "SETUP_READY_ACK")
		require.NoError(t, admitErr)
		require.Equal(t, string(own.data), strings.Join(parts[:5], "@"), "the producer's own call, unchanged by the contract and the processor")
		// The call as the shard's processor enters it, from the result's own
		// fields: its sender, value, gas and call type.
		callID, decodeErr := hex.DecodeString(parts[6])
		require.NoError(t, decodeErr)
		callerCallID, decodeErr := hex.DecodeString(parts[7])
		require.NoError(t, decodeErr)
		asynchronous = append(asynchronous, &vmcommon.AsyncArguments{CallID: callID, CallerCallID: callerCallID})
		call := vmcommon.OutputTransfer{Data: []byte(strings.Join(parts[:6], "@")), GasLimit: leg.GasLimit, Value: leg.Value,
			CallType: leg.CallType, SenderAddress: leg.SndAddr}
		shards = append(shards, side.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), call) }))
		require.NotEmpty(t, shards[id].outputs[0].ReturnData, "shard %d answered", id)
	}

	// drive sends one more transaction of any account to the ESDT contract
	// through the same processor, after the world's own.
	nonce := w.tx.Nonce
	drive := func(function string, arguments ...[]byte) (vmcommon.ReturnCode, error) {
		data := function
		for _, argument := range arguments {
			data += "@" + hexEncode(argument)
		}
		nonce++
		return w.processor.ExecuteSmartContractTransaction(&nativeTx.Transaction{Nonce: nonce, Value: big.NewInt(0),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), SndAddr: bytes.Repeat([]byte{0x5d}, 32), GasPrice: w.tx.GasPrice, GasLimit: 10_000_000,
			Data: []byte(data), ChainID: w.tx.ChainID, Version: w.tx.Version}, nil, w.target(t))
	}
	transition, err := p.origin.transition(p.token, "SETUP_READY_ACK")
	require.NoError(t, err)
	// The phase's record, read from the world's store as it stands.
	records := &convergenceRecords{codec: p.origin.codec, maxShards: 3}
	key, binding, err := records.encode(transition)
	require.NoError(t, err)
	require.Equal(t, ready, binding)
	credited := func() int {
		progress, loadErr := records.load(key, binding, 3)
		require.NoError(t, loadErr)
		count := 0
		for _, entry := range progress.acks {
			if len(entry) != 0 {
				count++
			}
		}
		return count
	}
	present := func(s *sp238SSetupShard, extra ...[]byte) (vmcommon.ReturnCode, error) {
		// The metachain block in execution names this shard's finalized header.
		p.block.hash, p.block.header = s.f.bHash, s.f.w.Consumer
		arguments := append([][]byte{[]byte(ConvergenceFamilySetup), []byte("SETUP_READY_ACK"), p.token, {0, 0, 0, byte(s.shard)}, s.origin,
			s.evidence(t, ackKey)}, extra...)
		return drive(PhaseAcknowledgeFunctionName, arguments...)
	}

	// Before any callback and any presentation nothing is credited, and a
	// presentation without the second item is a denial of the call.
	require.Zero(t, credited())
	code, err = present(shards[0])
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	p.requireProcessorV2()
	require.Zero(t, credited())

	// 3. The callbacks, as results through the processor.
	effect := func() *CarrierFundingState {
		leg, legErr := p.origin.admit(&vmcommon.VMOutput{}, p.token, "SETUP_READY_ACK")
		require.NoError(t, legErr)
		record, readErr := p.funding.Read(SetupPhaseCarrierClass, leg.effect)
		require.NoError(t, readErr)
		require.NotNil(t, record)
		return record
	}
	require.Equal(t, CarrierOpen, effect().Phase)
	for _, s := range shards {
		data := "@" + hexEncode([]byte{byte(vmcommon.Ok)})
		for _, item := range s.outputs[0].ReturnData {
			data += "@" + hexEncode(item)
		}
		// The shard's processor (version 2) ends a callback's data with the
		// four arguments of an asynchronous callback, derived from the two it
		// received with the call; the metachain's processor removes them
		// before the contract sees the callback. They are composed here by
		// the processor's own functions.
		crypto := hooks.NewVMCryptoHook()
		withAsync, appendErr := contexts.AppendAsyncArgumentsToCallbackCallData(crypto, []byte(data), asynchronous[s.shard],
			smartContract.NewArgumentParser().ParseArguments)
		require.NoError(t, appendErr)
		require.Len(t, strings.Split(string(withAsync), "@"), len(strings.Split(data, "@"))+4)
		data = string(withAsync)
		callback := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: registryDeltaSystemAddress(s.shard),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), CallType: vmData.AsynchronousCallBack, GasPrice: w.tx.GasPrice,
			GasLimit:   sp238SPrices[SetupPhaseCarrierClass].Success + sp238SPrices[SetupPhaseCarrierClass].Completion,
			PrevTxHash: []byte("leg"), OriginalTxHash: []byte("driver"), Data: []byte(data)}
		code, err = w.processor.ProcessSmartContractResult(callback)
		require.NoError(t, err, "shard %d", s.shard)
		require.Equal(t, vmcommon.Ok, code, "shard %d", s.shard)
	}
	require.Equal(t, CarrierTerminal, effect().Phase, "each leg got its one outcome from its callback")
	require.Zero(t, credited(), "an outcome is no acknowledgement")

	// 4. The presentations.
	for i, s := range shards {
		// The second item of another shard is a denial and credits nothing.
		code, err = present(s, shards[(i+1)%3].evidence(t, stateKey))
		require.NoError(t, err)
		require.Equal(t, vmcommon.UserError, code, "shard %d with another shard's item", s.shard)
		require.Equal(t, i, credited())
		code, err = present(s, s.evidence(t, stateKey))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code, "shard %d", s.shard)
		require.Equal(t, i+1, credited())
	}
	// The same presentation again credits nothing more.
	_, err = present(shards[0], shards[0].evidence(t, stateKey))
	require.NoError(t, err)
	require.Equal(t, 3, credited())

	// 5. The phase as the seal reads it: every shard acknowledged.
	progress, err := records.load(key, binding, 3)
	require.NoError(t, err)
	require.True(t, progress.full(), "the readiness phase is fully acknowledged: the seal's precondition")
	require.Equal(t, sp238SLifecycle(string(p.token), 1, "SETUP"), p.lifecycle(), "no lifecycle state moved without the seal")
}

// Owner decision 64 B at the setup transitions ("Resolve authority version
// numbering consistently across the experimental formats. Preserve
// monotonicity, exact predecessor binding and existing authorization
// guarantees."), through the processor. The Program Administration set a
// token's seal and open are certified by is the set installed for the token.
//
//   - A first set of VERSION 0 with no predecessor authorizes both; a
//     certificate naming the neighbouring version, or any predecessor, is
//     refused.
//   - Its successor as the installed set (version 1, predecessor version 0
//     and the first set's hash) authorizes both with a certificate naming
//     exactly that predecessor; naming none, another predecessor version,
//     another predecessor hash or a neighbouring version is refused.
//
// Every refusal is an ordinary denial. What this does not show: a rotation
// of the installed set after registration — the node has no operation that
// installs a successor for a token; here the successor is the set the intent
// proposed and the installation recorded.
func TestQualSP238SSetupUnderAProgrammeAdministrationSetOfVersionZeroAndItsSuccessor(t *testing.T) {
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	var first []byte
	zero := func(fields [][]byte) { fields[2], fields[7], fields[8] = u64(0), nil, nil }
	successor := func(fields [][]byte) {
		zero(fields)
		first = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), qualRecordFrame(fields...)))
		fields[2], fields[7], fields[8] = u64(1), u64(0), first
	}
	run := func(next string, pa func([][]byte), certificate func(*sp238SCertificate)) vmcommon.ReturnCode {
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next, pa: pa, certificate: certificate})
		before := p.lifecycle()
		code, err := p.r.run()
		require.NoError(t, err)
		require.NotEqual(t, vmcommon.ExecutionFailed, code)
		if code != vmcommon.Ok {
			require.Equal(t, before, p.lifecycle())
			require.Empty(t, p.legs())
		} else {
			require.Equal(t, sp238SLifecycle(string(p.token), 1, next), p.lifecycle())
			require.Len(t, p.legs(), 3)
		}
		return code
	}
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		// The first set, version 0.
		require.Equal(t, vmcommon.Ok, run(next, zero, func(c *sp238SCertificate) {
			require.Equal(t, u64(0), c.set.version, "the world's set has version 0")
		}), "%s under a first set of version 0", next)
		for label, alter := range map[string]func(*sp238SCertificate){
			"named as version 1":                     func(c *sp238SCertificate) { c.namedVersion = u64(1) },
			"with a predecessor version and no hash": func(c *sp238SCertificate) { c.predecessorVersion = 1 },
			"with a predecessor hash":                func(c *sp238SCertificate) { c.predecessor = qualA38Hash([]byte("none")) },
		} {
			require.Equal(t, vmcommon.UserError, run(next, zero, alter), "%s, the first set %s", next, label)
		}
		// Its successor.
		named := func(c *sp238SCertificate) { c.predecessorVersion, c.predecessor = 0, first }
		require.Equal(t, vmcommon.Ok, run(next, successor, func(c *sp238SCertificate) {
			require.Equal(t, u64(1), c.set.version, "the world's set has version 1")
			named(c)
		}), "%s under the successor of a set of version 0", next)
		for label, alter := range map[string]func(*sp238SCertificate){
			"naming no predecessor":           func(*sp238SCertificate) {},
			"naming predecessor version 1":    func(c *sp238SCertificate) { named(c); c.predecessorVersion = 1 },
			"naming another predecessor hash": func(c *sp238SCertificate) { named(c); c.predecessor = qualA38Hash([]byte("another")) },
			"named as version 0":              func(c *sp238SCertificate) { named(c); c.namedVersion = u64(0) },
			"named as version 2":              func(c *sp238SCertificate) { named(c); c.namedVersion = u64(2) },
		} {
			require.Equal(t, vmcommon.UserError, run(next, successor, alter), "%s, the successor %s", next, label)
		}
	}
}

// The seal and the open for every token family, each through the processor:
// the consumed intent requests the family and the token's CEB carries its
// type. The two transitions do not depend on the family — no statement of
// the setup lifecycle, its host or the seal's replication reads it — and the
// test shows the same result for all seven: the lifecycle record advances and
// one call per execution shard leaves the processor. (The shard's readiness
// of each family is tested where the family matters, at the shard.)
func TestQualSP238SSealAndOpenForEveryTokenFamily(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.DynamicNFTESDT, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		for _, next := range []string{"SETUP_SEALED", "OPEN"} {
			p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next, family: family})
			wanted, err := core.ConvertESDTTypeToUint32(family)
			require.NoError(t, err, family)
			require.Equal(t, wanted, p.ceb.body.tokenType, "%s: the world's CEB carries the family", family)
			code, err := p.r.run()
			require.NoError(t, err, "%s %s", family, next)
			require.Equal(t, vmcommon.Ok, code, "%s %s", family, next)
			require.Equal(t, sp238SLifecycle(string(p.token), 1, next), p.lifecycle(), "%s %s", family, next)
			require.Len(t, p.legs(), 3, "%s %s", family, next)
		}
	}
	// The types are distinct: seven different worlds were run.
	seen := map[uint32]bool{}
	for _, family := range families {
		wanted, err := core.ConvertESDTTypeToUint32(family)
		require.NoError(t, err)
		seen[wanted] = true
	}
	require.Len(t, seen, 7)
}

// Owner decision 77 rule A, the dimension "no header-time context" (DEFECTS
// item 28) for the three setup driver operations. They are not lease-bound:
// a driver transaction carries no native validation receipt and reaches the
// drivers through the system contract's endpoint on the ordinary route of
// the processor — the route used here (the world's own transaction is not
// run). With the header evaluation of the block ended — the state in which
// the time source issues no context; this world's hook has no per-header
// enforcement predicate, and the drivers read the same source and cannot
// tell the cause — each driver call of the exact valid shape, on a token in
// the state where the call otherwise succeeds, is run through the real
// processor. The control: the same call with the block in evaluation opens
// the phase and hands on three calls.
func TestQualSP238SNoSetupDriverWithoutAHeaderContextEndsInTheFatalClass(t *testing.T) {
	drive := func(p *sp238SProcessor, driver []string) (vmcommon.ReturnCode, error) {
		w := p.r.w
		data := driver[0] + "@" + hexEncode(p.token)
		for _, argument := range driver[1:] {
			data += "@" + hexEncode([]byte(argument))
		}
		return w.processor.ExecuteSmartContractTransaction(&nativeTx.Transaction{Nonce: w.tx.Nonce + 1, Value: big.NewInt(0),
			RcvAddr: bytes.Clone(core.ESDTSCAddress), SndAddr: bytes.Repeat([]byte{0x5d}, 32), GasPrice: w.tx.GasPrice, GasLimit: 10_000_000,
			Data: []byte(data), ChainID: w.tx.ChainID, Version: w.tx.Version}, nil, w.target(t))
	}
	open := []string{SetupPhaseOpenFunctionName, "SETUP_READY_ACK"}
	// The control, on the ordinary route with the block in evaluation.
	control := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: open})
	control.r.w.confirmEpoch()
	code, err := drive(control, open)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	control.requireProcessorV2()
	require.Len(t, control.legs(), 3)
	require.NotEmpty(t, control.r.system(sp238SPhaseKey(control.ceb, "SETUP_READY_ACK")))

	outcomes := map[string]string{}
	for label, driver := range map[string][]string{
		"DRWAOpenSetupPhase, readiness":      open,
		"DRWAOpenSetupPhase, quiescence":     {SetupPhaseOpenFunctionName, "DRWAQuiescenceAck"},
		"DRWARedriveSetupPhase":              {SetupPhaseRedriveFunctionName, "SETUP_READY_ACK", string([]byte{0, 0, 0, 1})},
		"DRWARedriveLifecycleSeal":           {LifecycleSealRedriveFunctionName, string([]byte{0, 0, 0, 1})},
		"DRWAOpenSetupPhase, no phase":       {SetupPhaseOpenFunctionName},
		"DRWARedriveLifecycleSeal, no shard": {LifecycleSealRedriveFunctionName},
	} {
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: open})
		w := p.r.w
		w.confirmEpoch()
		w.end()
		_, contextErr := w.hook.EvaluatedHeaderTimeContext()
		require.ErrorIs(t, contextErr, ErrInactiveHeaderTime, label)
		before := p.lifecycle()
		code, err = drive(p, driver)
		outcomes[label] = fmt.Sprintf("code %s, error %v, calls handed on %d, phase record %d bytes", code, err, len(p.legs()),
			len(p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK"))))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		// An ordinary denial of the transaction: nothing opened, funded,
		// emitted or written.
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, p.legs(), label)
		require.Empty(t, p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK")), label)
		require.Equal(t, before, p.lifecycle(), label)
	}
	for label, outcome := range outcomes {
		t.Logf("SP2-38_S_NOCONTEXT %s: %s", label, outcome)
	}
}

// DEFECTS item 37, corrected (owner decision entry 77, point 2 A): the valid
// seal and the valid open, through the lease route, when the chain-global
// retained-record budget of the convergence host and the funding owner has
// less room than the operation retains, are an ORDINARY DENIAL — the
// transaction is processed, the caller gets a user error, nothing of the
// operation is written — and never the lease's fatal class. Until the
// correction the budget was charged only inside the operation's writes and
// every limit below the need ended in vm.ErrDRWAExecution; this test pinned
// those results and now asserts none remains.
//
// The pre-check asks, reading only and before the first write, for exactly
// what the writes retain: the smallest limit under which each operation
// succeeds is the same as measured before the pre-check existed, on each of
// the three axes (a pre-check asking for more would raise it; one asking for
// less would leave a fatal result below it). The seal retains four new
// records (one completion receipt, its phase's receipt and progress record,
// the funding record), the open three (two completion receipts, the funding
// record); one record of the budget is used in this world before either.
// Every limit from 1 to past the boundary is run on the record and rate
// axes, and every byte count from 1 to past the boundary on the byte axis.
//
// The operations are constructed as the factory's installer constructs them
// (NewSetupOrigin with the node's *ConvergenceHost and *CarrierFunding,
// NewSetupOperations over it); the pre-check calls those concrete owners'
// methods and uses no type assertion that a binding could leave unanswered.
func TestQualSP238SDefect37SealAndOpenAreDeniedWhenTheBudgetIsShort(t *testing.T) {
	for _, pin := range []struct {
		next, field string
		first       uint64
	}{
		// The world's planted budget counts the genesis exempt record (owner
		// decision entries 117 and 128): one record and 49 bytes more than
		// before (Records 5 and 4, RetainedBytes 1183 and 577); the rate
		// boundaries are unchanged - the plant leaves the rate fields at zero.
		// It also counts what the admission of decision-1 retained (owner
		// decisions 115 and 128 item 1: its record, the standing record and
		// its withdrawal record's reserved room): 3 records and 577 bytes more
		// (before: Records 6 and 5, RetainedBytes 1232 and 626); the rate
		// boundaries unchanged (decision-1 admitted in an earlier epoch).
		{"SETUP_SEALED", "Records", 9}, {"SETUP_SEALED", "RetainedBytes", 1809}, {"SETUP_SEALED", "NewRecordsPerEpoch", 4},
		{"OPEN", "Records", 8}, {"OPEN", "RetainedBytes", 1203}, {"OPEN", "NewRecordsPerEpoch", 3},
	} {
		before := map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"}[pin.next]
		fatal, denied := 0, 0
		for n := uint64(1); n <= pin.first+3; n++ {
			// One subtest per limit value (DEFECTS 79): its world is built from
			// the subtest's t, so the world's cleanups run when the subtest
			// ends, not when the whole test does; the assertions are the same
			// for every n.
			t.Run(fmt.Sprintf("%s/%s/%d", pin.next, pin.field, n), func(t *testing.T) {
				limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
				switch pin.field {
				case "Records":
					limits.Records = n
				case "RetainedBytes":
					limits.RetainedBytes = n
				default:
					limits.NewRecordsPerEpoch = n
				}
				p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: pin.next, limits: &limits})
				code, err := p.r.run()
				if errors.Is(err, vm.ErrDRWAExecution) || code == vmcommon.ExecutionFailed {
					fatal++
				}
				require.NoError(t, err, "%s, %s %d", pin.next, pin.field, n)
				if n < pin.first {
					denied++
					require.Equal(t, vmcommon.UserError, code, "%s, %s %d: a denial", pin.next, pin.field, n)
					require.Equal(t, sp238SLifecycle(string(p.token), 1, before), p.lifecycle(), "%s, %s %d: nothing written", pin.next, pin.field, n)
					require.Empty(t, p.legs(), "%s, %s %d: nothing sent", pin.next, pin.field, n)
					return
				}
				require.Equal(t, vmcommon.Ok, code, "%s, %s %d: the smallest limit that suffices is %d", pin.next, pin.field, n, pin.first)
				require.Equal(t, sp238SLifecycle(string(p.token), 1, pin.next), p.lifecycle(), "%s, %s %d", pin.next, pin.field, n)
			})
		}
		require.Zero(t, fatal, "%s, %s: no limit ends in the fatal class", pin.next, pin.field)
		require.Equal(t, int(pin.first-1), denied, "%s, %s", pin.next, pin.field)
	}
}

// The driver transaction DRWAOpenSetupPhase through the processor (ordinary
// route, processor version 2) when the opening cannot be completed: with less
// room in the chain-global budget than the opening retains, on each of the
// three axes, and with a fan-out priced above the transaction's gas. What the
// caller sees is an ordinary failed call — the processor returns a user
// error and no error of its own, the fatal class does not occur — and
// afterwards the node holds no phase record, the chain-global budget record
// is byte for byte the one before (so neither the phase's receipt, its
// progress record nor a funding record was retained) and nothing left the
// processor. From the smallest sufficient limit the same transaction opens
// the phase.
func TestQualSP238SOpenSetupPhaseTransactionThatCannotCompleteLeavesNothing(t *testing.T) {
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	run := func(limits *RegistrationResourceLimits, prices map[string]CarrierPrice, label string) bool {
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, driver: []string{"DRWAOpenSetupPhase", "SETUP_READY_ACK"}, limits: limits, prices: prices})
		before := p.r.system(budgetKey)
		code, err := p.runOrdinary()
		require.NoError(t, err, label)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.NotEqual(t, vmcommon.ExecutionFailed, code, label)
		p.requireProcessorV2()
		if code == vmcommon.Ok {
			require.NotEmpty(t, p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK")), label)
			require.Len(t, p.legs(), 3, label)
			return true
		}
		require.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, p.r.system(sp238SPhaseKey(p.ceb, "SETUP_READY_ACK")), "%s: no phase record", label)
		require.Equal(t, before, p.r.system(budgetKey), "%s: nothing retained under the budget", label)
		require.Empty(t, p.legs(), "%s: nothing left the processor", label)
		return false
	}
	for _, axis := range []string{"Records", "RetainedBytes", "NewRecordsPerEpoch"} {
		with := func(n uint64) *RegistrationResourceLimits {
			limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
			switch axis {
			case "Records":
				limits.Records = n
			case "RetainedBytes":
				limits.RetainedBytes = n
			default:
				limits.NewRecordsPerEpoch = n
			}
			return &limits
		}
		low, high := uint64(1), uint64(1<<16)
		require.False(t, run(with(low), nil, axis+" 1"), "%s 1 does not suffice", axis)
		require.True(t, run(with(high), nil, axis+" ample"))
		for high-low > 1 {
			middle := low + (high-low)/2
			if run(with(middle), nil, fmt.Sprintf("%s %d", axis, middle)) {
				high = middle
			} else {
				low = middle
			}
		}
		t.Logf("%s: the driver transaction opens the phase from %d and is an ordinary failed call below", axis, high)
	}
	// A fan-out the transaction's gas cannot pay.
	prices := map[string]CarrierPrice{}
	for class, price := range sp238SPrices {
		price.Source = 60_000_000
		prices[class] = price
	}
	require.False(t, run(nil, prices, "a fan-out priced above the transaction's gas"))
}

// The seed handed to another world builds the same world as
// sp238SProcessorNew: planted into Lane E's registration world, with the
// original's data taken from it and the setup half's owners installed on it,
// the valid seal seals and the valid open opens through the lease route, and
// with a budget of one record each is denied.
func TestQualSP238SSeedForAnotherWorldCarriesTheSealAndTheOpen(t *testing.T) {
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		for _, short := range []bool{false, true} {
			var limits *RegistrationResourceLimits
			if short {
				limits = &RegistrationResourceLimits{Records: 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
			}
			plant, original, install, phase := sp238SSeed(t, next, limits)
			r := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(0), certificates: &sp238Certificates{}, intentGas: 5000000}
			sp238WorldFrom(t, r, plant, original)
			install(r)
			code, err := r.run()
			require.NoError(t, err, "%s, short budget %v", next, short)
			before := map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"}[next]
			if short {
				require.Equal(t, vmcommon.UserError, code, next)
				require.Equal(t, sp238SLifecycle("TOKEN-abcdef", 1, before), phase(), next)
				continue
			}
			require.Equal(t, vmcommon.Ok, code, next)
			require.Equal(t, sp238SLifecycle("TOKEN-abcdef", 1, next), phase(), next)
		}
	}
}

// The open through the lease route when one of its three state predicates
// has no source on the node — the token-admin state at the open, the
// SupplyState at the supply origin, the PositionTrackingState of a
// preserve-and-close token (Part A L2489-2503, L4528-4531): an ordinary
// denial, the lifecycle record still SETUP_SEALED, nothing handed on, never
// the fatal class. Every other source of the world is a named TEST stub; the
// control with all of them opens. No product node has any of the three, so
// no product node opens for these reasons too, beside the emergency head and
// a shard's quiescence source. The seal is not asked for the supply or the
// tracking state: without those two sources it still seals.
func TestQualSP238SOpenWithoutAStatePredicatesSourceIsADenial(t *testing.T) {
	control := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "OPEN"})
	code, err := control.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	name := string(control.token)
	require.Equal(t, sp238SLifecycle(name, 1, "OPEN"), control.lifecycle())
	preserve := string(control.ceb.body.closurePlan) == "preserve-and-close"
	t.Logf("the world's closure plan: %s", control.ceb.body.closurePlan)
	for _, without := range []string{"admin", "supply", "positions", "fences"} {
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "OPEN", without: without})
		code, err = p.r.run()
		require.NoError(t, err, without)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, without)
		if without == "positions" && !preserve {
			require.Equal(t, vmcommon.Ok, code, "burn-and-retire: no PositionTrackingState is created or required")
			continue
		}
		require.Equal(t, vmcommon.UserError, code, "without the %s source", without)
		require.Equal(t, sp238SLifecycle(name, 1, "SETUP_SEALED"), p.lifecycle(), without)
		require.Empty(t, p.legs(), without)
	}
	for _, without := range []string{"supply", "positions", "fences"} {
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "SETUP_SEALED", without: without})
		code, err = p.r.run()
		require.NoError(t, err, without)
		require.Equal(t, vmcommon.Ok, code, "the seal does not ask the %s source", without)
	}
}
