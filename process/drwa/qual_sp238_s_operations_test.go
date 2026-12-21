package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
)

// sp238SAdmin is a TEST verifier of the seal's token-admin precondition. No
// product code provides one (the check of Part A L2480-2487 is built nowhere).
type sp238SAdmin struct {
	err   error
	asked int
}

func (a *sp238SAdmin) IsInterfaceNil() bool { return a == nil }
func (a *sp238SAdmin) VerifySetupAdminState([]byte, uint64, []byte) error {
	a.asked++
	return a.err
}

// sp238SEmergency is a TEST source of the token's emergency head. No product
// code provides one (tracker row SP2-54).
type sp238SEmergency struct{ err error }

func (e *sp238SEmergency) IsInterfaceNil() bool                        { return e == nil }
func (e *sp238SEmergency) VerifyTokenRestrictionInactive([]byte) error { return e.err }

// sp238SSupply is a TEST source of the open's condition on the SupplyState at
// the supply origin, for the tests that choose its answer. The product's
// source is the setup origin (VerifyOpenSupplyState).
type sp238SSupply struct {
	err   error
	asked int
}

func (s *sp238SSupply) IsInterfaceNil() bool { return s == nil }
func (s *sp238SSupply) VerifyOpenSupplyState([]byte, uint64, []byte) error {
	s.asked++
	return s.err
}

// sp238SPositions is a TEST source of the open's condition on the
// PositionTrackingState of a preserve-and-close token, for the tests that
// choose its answer. The product's source is the setup origin
// (VerifyOpenPositionTracking).
type sp238SPositions struct {
	err   error
	asked int
}

func (s *sp238SPositions) IsInterfaceNil() bool { return s == nil }
func (s *sp238SPositions) VerifyOpenPositionTracking([]byte, uint64, []byte) error {
	s.asked++
	return s.err
}

// sp238SFences is a TEST source of the open's condition "no prohibited
// owner/fence" (Part B L960; DEFECTS 55), for the tests that choose its
// answer. No product source exists: the records it would read have no writer.
type sp238SFences struct {
	err   error
	asked int
}

func (s *sp238SFences) IsInterfaceNil() bool { return s == nil }
func (s *sp238SFences) VerifyNoProhibitedOwnerOrFence([]byte, uint64, []byte) error {
	s.asked++
	return s.err
}

// sp238SOps is the metachain on which the setup seal and the open run as
// lease operations: Lane E's registration world (a real registration through
// the processor and the real installation of the intent's programme authority
// sets), with the token Active in SETUP under a real CEB — the Active record
// and the first lifecycle record are planted, since the activation entry is
// Lane H's and not built — and the metachain owners of the setup half.
type sp238SOps struct {
	t        *testing.T
	i        *sp238Installation
	m        *sp238SSetupMeta
	accounts state.AccountsAdapter
	ops      *SetupOperations
	admin    *sp238SAdmin
	effects  *OpenEffects
	// afterReadiness, when set, observes each shard after it delivered the
	// readiness phase of the F1 setup-through-OPEN world, before the seal.
	afterReadiness func(*sp238SOps, *sp238SSetupShard)
	// Optional labelled in-process source fixture for the first-OPEN
	// quiescence owner. Nil retains the existing setup fixture exactly.
	setupWithQuiescence func(*sp238SSetupShard) *SetupShard
	afterQuiescenceReadiness func(*sp238SSetupShard, *SetupShard)
}

func (o *sp238SOps) setupShardWithQuiescence(s *sp238SSetupShard) *SetupShard {
	if o.setupWithQuiescence != nil {
		return o.setupWithQuiescence(s)
	}
	return s.setup(true)
}

func sp238SOpsNew(t *testing.T, customize ...func(*cebBody)) *sp238SOps {
	t.Helper()
	return sp238SOpsForPlan(t, nil, customize...)
}

func sp238SOpsForPlan(t *testing.T, plan []byte, customize ...func(*cebBody)) *sp238SOps {
	t.Helper()
	return sp238SOpsForPlanWithTrie(t, plan, false, customize...)
}

func sp238SOpsForPlanWithTrie(t *testing.T, plan []byte, auto bool, customize ...func(*cebBody)) *sp238SOps {
	t.Helper()
	i := sp238InstallationForPlanWithTrie(t, plan, auto)
	_, err := i.owner.Install(i.token, [][]byte{i.proof(0), i.proof(1)}, 1500)
	require.NoError(t, err)
	o := &sp238SOps{t: t, i: i, accounts: i.w.candidate.writer.state.accounts, admin: &sp238SAdmin{}}
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	records, err := newRegistrationRecords(o.accounts, m, h, 4096)
	require.NoError(t, err)
	intent, err := records.intent(i.ctx.intentID)
	require.NoError(t, err)
	family, err := core.ConvertESDTTypeToUint32(string(intent.body.requestedTokenFamily))
	require.NoError(t, err)
	coord := sp238SCoordinator(t, core.MetachainShardId)
	ceb := sp238NewCEB(t, string(i.token), 1, string(intent.body.closurePlan), func(b *cebBody) {
		b.tokenType = family
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
		for _, change := range customize {
			change(b)
		}
	})
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: o.accounts, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	ceb.install(t, gate, -1)
	token := string(i.token)
	sp238Put(t, o.accounts, append([]byte(registrationActivationPrefix), i.token...),
		qualRecordFrame(i.token, i.ctx.intentID, []byte("Active"), sp226Hash([]byte("readiness commitment"))))
	sp238Put(t, o.accounts, sp238SLifecycleKey(token), sp238SLifecycle(token, 1, "SETUP"))
	sp238Put(t, o.accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), bytes.Repeat([]byte{9}, 32)...))
	o.effects, err = NewOpenEffects(ArgsOpenEffects{Accounts: o.accounts, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	// Registration creates the metachain's accumulator of the token (Lane E's
	// integration; done here as its journal will).
	require.NoError(t, o.effects.Initialize(i.token))
	_, err = o.accounts.Commit()
	require.NoError(t, err)

	base := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	o.m = &sp238SSetupMeta{t: t, ceb: ceb, meta: &sp223World{t: t, store: i.w.store.qualNativeStore, hasher: h,
		block:  &sp223Block{epoch: i.w.header.Epoch, hash: base.bHash, header: base.w.Consumer},
		limits: RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, reader: base.reader}}
	o.m.build(gate, o.accounts)
	// The node's registration ingress, as the world installed it: the
	// operations read certificates with its bounds, in its domain.
	o.ops, err = NewSetupOperations(ArgsSetupOperations{Origin: o.m.origin, Registration: i.w.candidate.ingress, Coordinator: coord})
	require.NoError(t, err)
	require.False(t, o.ops.IsInterfaceNil())
	return o
}

func (o *sp238SOps) commit() {
	o.t.Helper()
	_, err := o.accounts.Commit()
	require.NoError(o.t, err)
}

func (o *sp238SOps) lifecycle() []byte {
	return qualRegistryValue(o.t, o.m.meta.store, string(sp238SLifecycleKey(string(o.i.token))))
}

// sp238SCertificate is what a setup certificate signs, for a test to alter.
type sp238SCertificate struct {
	use              scopedAuthorityUse
	role, transition string
	kind             string
	token, cebHash   []byte
	epoch            uint64
	notBefore, until uint64
	signers          []int
	roster           string
	// When set, the certificate names this set version, this predecessor
	// version and this predecessor hash instead of the signing set's own.
	namedVersion       []byte
	predecessorVersion uint64
	predecessor        []byte
	// set is the signing set as the builder's world holds it, given to the
	// alteration for it to read.
	set registrationApprovalAuthority
}

func (o *sp238SOps) signed(next string) sp238SCertificate {
	use := scopedSetupSeal
	if next == "OPEN" {
		use = scopedSetupOpen
	}
	return sp238SCertificate{use: use, role: "Program Administration Authority", transition: next, kind: "approval", token: o.i.token,
		cebHash: o.m.ceb.hash, epoch: 1, notBefore: 950, until: 1040, signers: []int{0, 2, 4}, roster: "PROGRAM_ADMINISTRATION"}
}

// frame is the certificate frame of the call: one certificate. The signed
// body is framed here field by field from the documented layout of the scoped
// authority certificate (the SP2-78 body), independently of the product's
// encoder; only the use's number is taken from the plan's table.
func (o *sp238SOps) frame(c sp238SCertificate) []byte {
	return sp238SCertificateFrame(o.i.ctx, o.i.sp238Registration.keys, c)
}

func sp238SCertificateFrame(ctx *registrationApprovalContext, keys map[string][]stded.PrivateKey, c sp238SCertificate) []byte {
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	meta := u32(0xFFFFFFFF)
	action := qualA38Hash(qualRecordFrame([]byte("SETUP_LIFECYCLE"), c.token, u64(c.epoch), c.cebHash))
	payload := qualA38Hash(qualRecordFrame(ctx.network, c.token, u64(c.epoch), c.cebHash, []byte(c.transition)))
	kind := qualRecordFrame(u32(uint32(c.use)), u32(1), []byte(c.kind), u32(0), nil, meta, meta, action, action)
	set := ctx.pa
	if c.namedVersion != nil {
		set.version = c.namedVersion
	}
	body := qualRecordFrame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), ctx.network, []byte("DRWA/SCOPED_AUTHORITY/experimental1"), u64(1),
		[]byte(c.role), set.scope, qualRecordFrame(c.token), kind, payload, set.setID, set.version, set.bodyHash, u64(c.predecessorVersion), c.predecessor,
		u64(c.notBefore), u64(c.until), nil)
	digest := qualA38Hash(body)
	indices, signatures := make([][]byte, len(c.signers)), make([][]byte, len(c.signers))
	for i, member := range c.signers {
		indices[i], signatures[i] = u64(uint64(member)), stded.Sign(keys[c.roster][member], digest)
	}
	return qualRecordFrame(qualRecordFrame(set.setID, set.bodyHash, set.version, u64(c.notBefore), u64(c.until),
		qualRecordFrame(indices...), qualRecordFrame(signatures...)))
}

// run enters a lease operation as the lease does: inside the operation of the
// node's own containment owner, at the evaluated header, with the call input.
func (o *sp238SOps) run(operation LeaseOperation, caller []byte, arguments [][]byte, gas uint64) (*vmcommon.VMOutput, error) {
	o.t.Helper()
	candidate := o.i.w.candidate
	context, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(o.t, err)
	var output *vmcommon.VMOutput
	err = candidate.writer.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var e error
		output, e = operation(LeaseOperationCall{Input: &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller,
			CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasProvided: gas, Arguments: arguments},
			RecipientAddr: bytes.Clone(core.ESDTSCAddress)}, Operation: op, Context: context, Accounts: o.accounts,
			Boundary: candidate.writer.boundary, Headers: o.i.w.hook})
		return nil, e
	})
	return output, err
}

func (o *sp238SOps) refused(label string, operation LeaseOperation, caller []byte, arguments [][]byte) {
	o.t.Helper()
	root, journal := o.m.state()
	held := o.lifecycle()
	output, err := o.run(operation, caller, arguments, 1000)
	require.Error(o.t, err, label)
	require.Nil(o.t, output, label)
	after, afterJournal := o.m.state()
	require.Equal(o.t, root, after, label)
	require.Equal(o.t, journal, afterJournal, label)
	require.Equal(o.t, held, o.lifecycle(), label)
}

// faulted runs the operation with the n-th data read (or account load) of
// the node's store failing, for n = 1, 2, ... Each faulted run must be
// refused and leave the node as it was. It returns the output of the first
// run that meets no fault, and the number of faulted runs.
func (o *sp238SOps) faulted(loads bool, operation LeaseOperation, caller []byte, arguments [][]byte) (*vmcommon.VMOutput, int) {
	o.t.Helper()
	store := o.m.meta.store
	native := store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected store fault")}
	store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { store.AccountsAdapter = native }()
	for at := 1; ; at++ {
		require.Less(o.t, at, 3000)
		// The test's own reads are not faulted.
		fault.failRead, fault.failLoad = 0, 0
		root, journal := o.m.state()
		held := o.lifecycle()
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
		if loads {
			fault.failRead, fault.failLoad = 0, at
		}
		output, err := o.run(operation, caller, arguments, 1000)
		hit := (loads && fault.loads >= at) || (!loads && fault.reads >= at)
		fault.failRead, fault.failLoad = 0, 0
		if !hit {
			require.NoError(o.t, err, "the run that meets no fault")
			return output, at - 1
		}
		require.Error(o.t, err, "fault %d", at)
		after, afterJournal := o.m.state()
		require.Equal(o.t, root, after, "fault %d", at)
		require.Equal(o.t, journal, afterJournal, "fault %d", at)
		require.Equal(o.t, held, o.lifecycle(), "fault %d", at)
		// Round 57: a missing trie node at the same read or load keeps
		// the node-local class and its cause.
		o.r57NodeLocalAt(fault, loads, at, operation, caller, arguments)
	}
}

func (o *sp238SOps) r57NodeLocalAt(fault *sp238FaultStore, loads bool, at int, operation LeaseOperation, caller []byte, arguments [][]byte) {
	o.t.Helper()
	failure := fault.failure
	fault.failure = r57Missing()
	defer func() { fault.failure = failure }()
	root, journal := o.m.state()
	fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
	if loads {
		fault.failRead, fault.failLoad = 0, at
	}
	_, err := o.run(operation, caller, arguments, 1000)
	fault.failRead, fault.failLoad = 0, 0
	requireR57NodeLocal(o.t, err, "missing trie node at %d (loads %v)", at, loads)
	after, afterJournal := o.m.state()
	require.Equal(o.t, root, after)
	require.Equal(o.t, journal, afterJournal)
}

// From SETUP to OPEN on the metachain, with three execution shards, through
// the two lease operations: readiness acknowledged by every shard; the seal
// under one Program Administration certificate of the installed set, which
// completes the readiness phase, writes SETUP_SEALED, creates the seal's
// phase and replicates the seal, funded; every shard seals and acknowledges,
// and gives its quiescence; the open under its own certificate, which
// completes both phases, reads the metachain's own accumulator, writes OPEN
// and replicates it. Each refusal before a step leaves the node as it was.
func TestQualSP238SSealAndOpenAsLeaseOperations(t *testing.T) {
	o := sp238SOpsNew(t)
	w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
	name := string(token)
	initialRecords, initialBytes := f1ProfileSetupBudget(t, w)
	ready := sp238SReady(t, w.ceb)
	sealCertificate := o.frame(o.signed("SETUP_SEALED"))
	seal := [][]byte{token, sealCertificate}

	// Readiness is not complete: no seal.
	require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
	require.ErrorIs(t, o.ops.SetAdminStateVerifier(o.admin), ErrSetupTransition, "a second verifier")
	o.refused("no readiness phase", o.ops.Seal, issuer, seal)
	transfers := w.open("SETUP_READY_ACK")
	o.commit()
	o.refused("no shard acknowledged", o.ops.Seal, issuer, seal)
	var shards []*sp238SSetupShard
	for id := uint32(0); id < 3; id++ {
		shards = append(shards, w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) }))
	}
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)
	for i, s := range shards {
		if i == 2 {
			o.refused("two of three shards acknowledged", o.ops.Seal, issuer, seal)
		}
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		o.commit()
	}

	// The seal's own refusals.
	for label, alter := range map[string]func(*sp238SCertificate){
		"the open's certificate":               func(c *sp238SCertificate) { c.use, c.transition = scopedSetupOpen, "OPEN" },
		"a certificate for another transition": func(c *sp238SCertificate) { c.transition = "OPEN" },
		"a certificate of another use":         func(c *sp238SCertificate) { c.use = scopedActivation },
		"a certificate of another kind":        func(c *sp238SCertificate) { c.kind = "admission" },
		"another role's name":                  func(c *sp238SCertificate) { c.role = "Program Recovery Authority" },
		"another token":                        func(c *sp238SCertificate) { c.token = []byte("OTHER-abcdef") },
		"another CEB":                          func(c *sp238SCertificate) { c.cebHash = sp226Hash([]byte("other")) },
		"another CEB epoch":                    func(c *sp238SCertificate) { c.epoch = 2 },
		"two signers of five":                  func(c *sp238SCertificate) { c.signers = []int{0, 2} },
		"the admission set's keys":             func(c *sp238SCertificate) { c.roster = "REGISTER_TOKEN_ADMISSION" },
		"a window that has ended":              func(c *sp238SCertificate) { c.notBefore, c.until = 900, 990 },
		"a window that has not begun":          func(c *sp238SCertificate) { c.notBefore, c.until = 1010, 1090 },
		"a window longer than the bound":       func(c *sp238SCertificate) { c.notBefore, c.until = 900, 1100 },
	} {
		c := o.signed("SETUP_SEALED")
		alter(&c)
		o.refused(label, o.ops.Seal, issuer, [][]byte{token, o.frame(c)})
	}
	for label, arguments := range map[string][][]byte{
		"no certificate frame":    {token},
		"an empty frame":          {token, nil},
		"three arguments":         {token, sealCertificate, []byte("x")},
		"two certificates":        {token, qualRecordFrame(sp226Split(sealCertificate)[0], sp226Split(sealCertificate)[0])},
		"bytes that are no frame": {token, {0xff}},
		"another token":           {[]byte("OTHER-abcdef"), sealCertificate},
		"what is no token":        {[]byte("token"), sealCertificate},
	} {
		o.refused(label, o.ops.Seal, issuer, arguments)
	}
	// Only the issuer of the token's consumed intent submits (owner decision
	// entry 72): a valid certificate from any other sender is refused, and no
	// contract address is a submitter.
	o.refused("a valid certificate from a sender that is not the issuer", o.ops.Seal, bytes.Repeat([]byte{7}, 32), seal)
	o.refused("a contract as sender", o.ops.Seal, append(make([]byte, 10), bytes.Repeat([]byte{7}, 22)...), seal)
	o.refused("a sender of another address width", o.ops.Seal, issuer[:31], seal)
	o.refused("the open before the seal", o.ops.Open, issuer, [][]byte{token, o.frame(o.signed("OPEN"))})
	o.admin.err = errors.New("token-admin state does not match the genesis CEB")
	o.refused("the token-admin precondition fails", o.ops.Seal, issuer, seal)
	o.admin.err = nil

	// DEFECTS 54: the seal reads the metachain's accumulator of the token;
	// without that source it is refused. The factory installs it with the
	// setup operations (drwaSetup.go); here it is installed now.
	o.refused("the seal without the metachain's accumulator source", o.ops.Seal, issuer, seal)
	require.NoError(t, o.ops.SetOpenEffects(o.effects))

	// The seal.
	// Every data read of the seal fails in turn first: each such run is
	// refused and leaves the node as it was; the run that meets no fault is
	// the seal.
	output, faults := o.faulted(false, o.ops.Seal, issuer, seal)
	require.Greater(t, faults, 20)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp238SLifecycle(name, 1, "SETUP_SEALED"), o.lifecycle())
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	sealCalls := sp232Transfers(output)
	require.Len(t, sealCalls, 3)
	for _, call := range sealCalls {
		// DEFECTS item 80 (Lane H, format only): the retained Destination
		// entry (40, this world's price) is the leg's last argument.
		require.Equal(t, "DRWALifecycleSeal@"+hexEncode(token)+"@0000000000000001@"+hexEncode([]byte("SETUP_SEALED"))+"@"+hexEncode(sealed)+"@"+hexEncode(sp280Limit(40)), string(call.Data))
		require.Equal(t, vmData.AsynchronousCall, call.CallType)
	}
	require.Equal(t, uint64(1000)-100-3*sealCalls[0].GasLimit, output.GasRemaining, "the fan-out is paid from the call's gas")
	require.NotEmpty(t, output.Logs, "the completed readiness phase is observed")
	o.commit()
	o.refused("the seal a second time", o.ops.Seal, issuer, seal)

	// Behind the seal: quiescence opened, every shard seals and gives both.
	openCertificate := o.frame(o.signed("OPEN"))
	open := [][]byte{token, openCertificate}
	require.ErrorIs(t, o.ops.SetOpenEffects(o.effects), ErrSetupTransition, "a second accumulator")
	emergency := &sp238SEmergency{}
	o.refused("no shard sealed", o.ops.Open, issuer, open)
	quiescent := sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))
	quiescenceCalls := w.open("DRWAQuiescenceAck")
	o.commit()
	sealAck := sp238SItemKey(convergenceAckPrefix, sealed)
	qAck, qState := sp238SItemKey(convergenceAckPrefix, quiescent), sp238SItemKey(setupQuiescenceStatePrefix, quiescent)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 13, func(s *sp238SSetupShard) {
			function := s.setup(true).Function()
			s.deliver(function, transfers[id])
			s.deliver(s.sealOwner(s.setup(false)).Function(), sealCalls[id])
			s.deliver(function, quiescenceCalls[id])
		})
		require.NoError(t, w.present("SETUP_SEALED", s, sealAck, w.sealExtra(s)), "shard %d seal", id)
		o.commit()
		if id == 2 {
			o.refused("sealed everywhere, quiescence of one shard missing", o.ops.Open, issuer, open)
		}
		require.NoError(t, w.present("DRWAQuiescenceAck", s, qAck, [][]byte{s.evidence(t, qState)}), "shard %d quiescence", id)
		o.commit()
	}

	// The open's own refusals.
	o.refused("no source of the token's emergency head (every product node)", o.ops.Open, issuer, open)
	require.NoError(t, o.ops.SetEmergencyHead(emergency))
	// The open's two state sources (each predicate's own cases are in
	// TestQualSP238SOpenRefusesWithoutEachOfItsStatePredicates).
	// The product's source: the setup origin, reading the seal's phase.
	require.NoError(t, o.ops.SetSupplyStateVerifier(w.origin))
	require.NoError(t, o.ops.SetPositionTrackingVerifier(w.origin))
	require.NoError(t, o.ops.SetOpenFenceVerifier(&sp238SFences{}))
	require.ErrorIs(t, o.ops.SetEmergencyHead(emergency), ErrSetupTransition, "a second source")
	emergency.err = errors.New("the token's emergency restriction is active")
	o.refused("the token's emergency restriction is active", o.ops.Open, issuer, open)
	emergency.err = nil
	o.refused("the seal's certificate", o.ops.Open, issuer, seal)
	o.refused("a valid open certificate from a sender that is not the issuer", o.ops.Open, bytes.Repeat([]byte{7}, 32), open)
	plane := qualRegistryValue(t, w.meta.store, genesisPlaneKey)
	sp238Put(t, o.accounts, []byte(genesisPlaneKey), append([]byte("FAIL_SAFE"), plane[9:]...))
	o.commit()
	o.refused("the plane is not NORMAL", o.ops.Open, issuer, open)
	sp238Put(t, o.accounts, []byte(genesisPlaneKey), plane)
	o.commit()
	// One metachain-origin effect of the token still open: the metachain's
	// own zero does not hold. (The accumulator refuses an addition behind the
	// seal; the record is altered here to the state of one open effect.)
	accumulator := append([]byte(openEffectsPrefix), qualRecordFrame(token)...)
	empty := qualRegistryValue(t, w.meta.store, string(accumulator))
	sp238Put(t, o.accounts, accumulator, qualRecordFrame([]byte(openEffectsTag), token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, sp226Hash([]byte("one effect"))))
	o.commit()
	o.refused("an effect of the metachain's own is open", o.ops.Open, issuer, open)
	sp238Put(t, o.accounts, accumulator, nil)
	o.commit()
	o.refused("the metachain has no accumulator of the token", o.ops.Open, issuer, open)
	sp238Put(t, o.accounts, accumulator, empty)
	o.commit()

	// The open.
	// Every account load of the open fails in turn first.
	output, faults = o.faulted(true, o.ops.Open, issuer, open)
	require.Greater(t, faults, 5)
	require.Equal(t, sp238SLifecycle(name, 1, "OPEN"), o.lifecycle())
	openCalls := sp232Transfers(output)
	require.Len(t, openCalls, 3)
	for _, call := range openCalls {
		// DEFECTS item 80 (Lane H, format only): the retained Destination
		// entry (40, this world's price) is the leg's last argument.
		require.Equal(t, "DRWALifecycleSeal@"+hexEncode(token)+"@0000000000000001@"+hexEncode([]byte("OPEN"))+"@"+hexEncode(sp280Limit(40)), string(call.Data))
	}
	require.Equal(t, uint64(1000)-100-3*openCalls[0].GasLimit, output.GasRemaining)
	o.commit()
	o.refused("the open a second time", o.ops.Open, issuer, open)
	o.refused("a seal after the open", o.ops.Seal, issuer, seal)
	finalRecords, finalBytes := f1ProfileSetupBudget(t, w)
	t.Logf("F1_PROFILE setup through OPEN budget delta records=%d bytes=%d", finalRecords-initialRecords, finalBytes-initialBytes)
	require.GreaterOrEqual(t, finalRecords, initialRecords)
	require.GreaterOrEqual(t, finalBytes, initialBytes)
	require.LessOrEqual(t, finalRecords-initialRecords, uint64(13))
	require.LessOrEqual(t, finalBytes-initialBytes, uint64(3624))
}

// The operations and their host at their own bounds.
func TestQualSP238SSetupOperationsConstructionAndHostBounds(t *testing.T) {
	o := sp238SOpsNew(t)
	ingress := o.i.w.candidate.ingress
	with := func(alter func(*ArgsRegistrationIngress)) *RegistrationIngress {
		args := ingress.args
		alter(&args)
		return &RegistrationIngress{args: args}
	}
	good := func() ArgsSetupOperations {
		return ArgsSetupOperations{Origin: o.m.origin, Registration: ingress, Coordinator: sp238SCoordinator(t, core.MetachainShardId)}
	}
	otherGeometry, err := sharding.NewMultiShardCoordinator(2, core.MetachainShardId)
	require.NoError(t, err)
	root, err := o.accounts.RootHash()
	require.NoError(t, err)
	journal := o.accounts.JournalLen()
	for label, alter := range map[string]func(*ArgsSetupOperations){
		"no origin": func(a *ArgsSetupOperations) { a.Origin = nil },
		"no registration ingress (a node without the switch)": func(a *ArgsSetupOperations) { a.Registration = nil },
		"no coordinator":                          func(a *ArgsSetupOperations) { a.Coordinator = nil },
		"an execution shard":                      func(a *ArgsSetupOperations) { a.Coordinator = sp238SCoordinator(t, 1) },
		"different legitimate metachain geometry": func(a *ArgsSetupOperations) { a.Coordinator = otherGeometry },
		"no marshaller": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.Marshaller = nil })
		},
		"no hasher": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.Hasher = nil })
		},
		"no domain source": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.Domain = nil })
		},
		"no record bound": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.RecordBytes = 0 })
		},
		"no member bound": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.MaxMembers = 0 })
		},
		"no validity bound": func(a *ArgsSetupOperations) {
			a.Registration = with(func(r *ArgsRegistrationIngress) { r.MaxValidity = 0 })
		},
	} {
		args := good()
		alter(&args)
		_, err := NewSetupOperations(args)
		require.ErrorIs(t, err, ErrSetupTransition, label)
	}
	_, err = NewSetupOperations(good())
	require.NoError(t, err)
	after, err := o.accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, o.accounts.JournalLen())
	var none *SetupOperations
	require.True(t, none.IsInterfaceNil())
	require.ErrorIs(t, o.ops.SetOpenEffects(nil), ErrSetupTransition)
	require.ErrorIs(t, o.ops.SetAdminStateVerifier(nil), ErrSetupTransition)
	require.ErrorIs(t, o.ops.SetEmergencyHead(nil), ErrSetupTransition)
	// The owner/fence source (DEFECTS 55): none, then once, then a second one.
	require.ErrorIs(t, o.ops.SetOpenFenceVerifier(nil), ErrSetupTransition)
	var noFences *sp238SFences
	require.ErrorIs(t, o.ops.SetOpenFenceVerifier(noFences), ErrSetupTransition, "a nil source in an interface")
	require.NoError(t, o.ops.SetOpenFenceVerifier(&sp238SFences{}))
	require.ErrorIs(t, o.ops.SetOpenFenceVerifier(&sp238SFences{}), ErrSetupTransition, "a second source")

	// A node with no deployment identity open, and one whose bounds do not
	// admit the certificates, refuse; as does a node without the seal's
	// precondition (the product's state today).
	token, issuer := o.i.token, o.i.ctx.issuer
	seal := [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}
	o.refused("no verifier of the token-admin precondition (every product node)", o.ops.Seal, issuer, seal)
	closed := good()
	closed.Registration = with(func(r *ArgsRegistrationIngress) { r.Domain = func() []byte { return nil } })
	ops, err := NewSetupOperations(closed)
	require.NoError(t, err)
	o.refused("no deployment identity open", ops.Seal, issuer, seal)
	other := good()
	other.Registration = with(func(r *ArgsRegistrationIngress) { r.Domain = func() []byte { return []byte("another-domain") } })
	ops, err = NewSetupOperations(other)
	require.NoError(t, err)
	require.NoError(t, ops.SetAdminStateVerifier(o.admin))
	o.refused("another network domain", ops.Seal, issuer, seal)
	narrow := good()
	narrow.Registration = with(func(r *ArgsRegistrationIngress) { r.FieldBytes = 1 })
	ops, err = NewSetupOperations(narrow)
	require.NoError(t, err)
	o.refused("bounds that admit no certificate", ops.Seal, issuer, seal)

	// The call's form.
	require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
	candidate := o.i.w.candidate
	context, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	input := func() *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: issuer, CallValue: big.NewInt(0), CallType: vmData.DirectCall,
			GasProvided: 1000, Arguments: seal}, RecipientAddr: bytes.Clone(core.ESDTSCAddress)}
	}
	for label, alter := range map[string]func(*LeaseOperationCall){
		"no input":             func(c *LeaseOperationCall) { c.Input = nil },
		"no operation":         func(c *LeaseOperationCall) { c.Operation = nil },
		"no context":           func(c *LeaseOperationCall) { c.Context = nil },
		"no boundary":          func(c *LeaseOperationCall) { c.Boundary = nil },
		"no time source":       func(c *LeaseOperationCall) { c.Headers = nil },
		"another store":        func(c *LeaseOperationCall) { c.Accounts = qualRegistrationStore(t, 0) },
		"an asynchronous call": func(c *LeaseOperationCall) { c.Input.CallType = vmData.AsynchronousCall },
		"no value":             func(c *LeaseOperationCall) { c.Input.CallValue = nil },
		"a value":              func(c *LeaseOperationCall) { c.Input.CallValue = big.NewInt(1) },
		"a token transfer":     func(c *LeaseOperationCall) { c.Input.ESDTTransfers = []*vmcommon.ESDTTransfer{{}} },
		"another recipient":    func(c *LeaseOperationCall) { c.Input.RecipientAddr = bytes.Repeat([]byte{1}, 32) },
		"no sender":            func(c *LeaseOperationCall) { c.Input.CallerAddr = nil },
	} {
		root, _ := o.m.state()
		err = candidate.writer.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			call := LeaseOperationCall{Input: input(), Operation: op, Context: context, Accounts: o.accounts, Boundary: candidate.writer.boundary, Headers: o.i.w.hook}
			alter(&call)
			_, e := o.ops.Seal(call)
			return nil, e
		})
		require.Error(t, err, label)
		after, _ := o.m.state()
		require.Equal(t, root, after, label)
	}

	// The host.
	codec := sp238SCodec(t, o.m.meta.store)
	host := &setupTransitionHost{approvals: &registrationApprovalCodec{source: codec, codec: codec}}
	require.False(t, host.IsInterfaceNil())
	_, err = newSetupTransitionHost(nil, nil, nil, scopedAuthorityLimits{}, nil, nil, nil, nil)
	require.ErrorIs(t, err, ErrSetupTransition)
	name := string(token)
	setup, sealed, opened := sp238SLifecycle(name, 1, "SETUP"), sp238SLifecycle(name, 1, "SETUP_SEALED"), sp238SLifecycle(name, 1, "OPEN")
	hash := sp226Hash([]byte("ceb"))
	require.NoError(t, host.ReserveSetupTransition(token, 1, hash, setup, sealed))
	require.NoError(t, host.ReserveSetupTransition(token, 1, hash, sealed, opened))
	for label, e := range map[string]error{
		"SETUP to OPEN":           host.ReserveSetupTransition(token, 1, hash, setup, opened),
		"backwards":               host.ReserveSetupTransition(token, 1, hash, sealed, setup),
		"another epoch's record":  host.ReserveSetupTransition(token, 2, hash, setup, sealed),
		"another token's record":  host.ReserveSetupTransition([]byte("OTHER-abcdef"), 1, hash, setup, sealed),
		"a hash of another width": host.ReserveSetupTransition(token, 1, hash[:31], setup, sealed),
		"an unknown successor":    host.ReserveSetupTransition(token, 1, hash, setup, sp238SLifecycle(name, 1, "REQUALIFYING")),
	} {
		require.ErrorIs(t, e, ErrSetupTransition, label)
	}
	digest, err := setupTransitionDigest(codec, []byte(sp238Domain), token, 1, hash, "OPEN")
	require.NoError(t, err)
	require.Equal(t, qualA38Hash(qualRecordFrame([]byte(sp238Domain), token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, hash, []byte("OPEN"))), digest)
}

// The setup lifecycle's host called directly, as the lifecycle owner calls
// it: each premise it reads from the node, and each argument, altered alone.
func TestQualSP238SSetupTransitionHostRefusals(t *testing.T) {
	o := sp238SOpsNew(t)
	token, ceb := o.i.token, o.m.ceb
	candidate := o.i.w.candidate
	admissions, approvals, err := candidate.ingress.recordsOver(candidate.writer, o.i.w.hook, []byte(sp238Domain))
	require.NoError(t, err)
	limits := scopedAuthorityLimits{members: 8, proofs: 1, bytes: 4096, lifetime: 100}
	admin, emergency := &sp238SAdmin{}, &sp238SEmergency{}
	host, err := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, o.effects, admin, emergency)
	require.NoError(t, err)
	host.supply, host.positions, host.fences = &sp238SSupply{}, &sp238SPositions{}, &sp238SFences{}
	context, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	commitment := sp226Hash([]byte("phase commitment"))
	dependencies := ceb.commitment(t)
	ready := setupPhaseEvidence{sp238SBinding(ceb, "SETUP_READY_ACK", "SETUP", "", dependencies), commitment}
	sealed := setupPhaseEvidence{sp238SBinding(ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", dependencies), commitment}
	quiescent := setupPhaseEvidence{sp238SBinding(ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", dependencies), commitment}
	view := func(lifecycle string) lifecycleReadView {
		return lifecycleReadView{token: token, cebHash: ceb.hash, cebEpoch: 1, activation: "Active", lifecycle: lifecycle,
			closurePlan: ceb.body.closurePlan, supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType}
	}
	sealFrame, openFrame := o.frame(o.signed("SETUP_SEALED")), o.frame(o.signed("OPEN"))
	seal := func() error {
		return host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame)
	}
	open := func() error {
		return host.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame)
	}
	require.NoError(t, seal())
	require.NoError(t, open())
	require.Equal(t, 2, admin.asked, "the seal asks the token-admin precondition, and the open asks it again: the state at the open (Part A L2489-2503)")

	// The three state predicates of the open, each alone (Part A L2489-2503,
	// L4528-4531): with every other predicate satisfied by a named TEST stub,
	// a predicate whose source is absent, or whose source reports that it
	// does not hold, refuses the open with that predicate's own cause and no
	// other; the host reads only, so nothing is written. The control: all
	// sources answer, the open is admitted. The position predicate is asked
	// for a preserve-and-close token only.
	rootBefore, journalBefore := o.m.state()
	for _, plan := range []string{"preserve-and-close", "burn-and-retire"} {
		v := view("SETUP_SEALED")
		v.closurePlan = []byte(plan)
		causes := []error{ErrSetupOpenAdminState, ErrSetupOpenSupplyState, ErrSetupOpenPositionTracking, ErrSetupOpenFence}
		// The fourth predicate's source for the next attempts (DEFECTS 55).
		var fences SetupOpenFenceVerifier = &sp238SFences{}
		attempt := func(adminSource *sp238SAdmin, supply *sp238SSupply, positions *sp238SPositions) error {
			var adminVerifier SetupAdminStateVerifier
			if adminSource != nil {
				adminVerifier = adminSource
			}
			h, buildErr := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, o.effects, adminVerifier, emergency)
			require.NoError(t, buildErr)
			if supply != nil {
				h.supply = supply
			}
			if positions != nil {
				h.positions = positions
			}
			h.fences = fences
			return h.VerifySetupTransition(context, v, "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame)
		}
		only := func(label string, err error, cause error) {
			require.ErrorIs(t, err, ErrSetupTransition, "%s / %s", plan, label)
			for _, other := range causes {
				if other == cause {
					require.ErrorIs(t, err, other, "%s / %s", plan, label)
				} else {
					require.NotErrorIs(t, err, other, "%s / %s: only its own cause", plan, label)
				}
			}
		}
		mismatch := errors.New("the source reports that the predicate does not hold")
		tracking := &sp238SPositions{}
		require.NoError(t, attempt(&sp238SAdmin{}, &sp238SSupply{}, tracking), "%s: the control", plan)
		require.Equal(t, plan == "preserve-and-close", tracking.asked == 1, "%s: the tracking state is asked for the preserve profile only", plan)
		only("no token-admin source", attempt(nil, &sp238SSupply{}, &sp238SPositions{}), ErrSetupOpenAdminState)
		refusing := attempt(&sp238SAdmin{err: mismatch}, &sp238SSupply{}, &sp238SPositions{})
		only("the token-admin state does not match", refusing, ErrSetupOpenAdminState)
		require.ErrorIs(t, refusing, mismatch)
		// DEFECTS 55: "no prohibited owner/fence" (Part B L960) - without a
		// source refused, with a refusing source refused, with an accepting
		// one the control above (which asked it).
		fences = nil
		only("no owner/fence source", attempt(&sp238SAdmin{}, &sp238SSupply{}, &sp238SPositions{}), ErrSetupOpenFence)
		fenced := &sp238SFences{err: mismatch}
		fences = fenced
		refusingFence := attempt(&sp238SAdmin{}, &sp238SSupply{}, &sp238SPositions{})
		only("a prohibited owner or fence is not excluded", refusingFence, ErrSetupOpenFence)
		require.ErrorIs(t, refusingFence, mismatch)
		require.Equal(t, 1, fenced.asked)
		accepting := &sp238SFences{}
		fences = accepting
		require.NoError(t, attempt(&sp238SAdmin{}, &sp238SSupply{}, &sp238SPositions{}), "%s: the control with an accepting owner/fence source", plan)
		require.Equal(t, 1, accepting.asked, "%s: the owner/fence source is asked", plan)
		fences = &sp238SFences{}
		only("no supply-state source", attempt(&sp238SAdmin{}, nil, &sp238SPositions{}), ErrSetupOpenSupplyState)
		refusing = attempt(&sp238SAdmin{}, &sp238SSupply{err: mismatch}, &sp238SPositions{})
		only("the supply state does not match", refusing, ErrSetupOpenSupplyState)
		require.ErrorIs(t, refusing, mismatch)
		if plan == "preserve-and-close" {
			only("no tracking-state source", attempt(&sp238SAdmin{}, &sp238SSupply{}, nil), ErrSetupOpenPositionTracking)
			refusing = attempt(&sp238SAdmin{}, &sp238SSupply{}, &sp238SPositions{err: mismatch})
			only("the tracking state is not established", refusing, ErrSetupOpenPositionTracking)
			require.ErrorIs(t, refusing, mismatch)
		} else {
			require.NoError(t, attempt(&sp238SAdmin{}, &sp238SSupply{}, nil), "burn-and-retire: no PositionTrackingState is created or required")
			require.NoError(t, attempt(&sp238SAdmin{}, &sp238SSupply{}, &sp238SPositions{err: mismatch}), "burn-and-retire: the tracking source is not asked")
		}
	}
	other := view("SETUP_SEALED")
	other.closurePlan = []byte("another plan")
	otherHost, err := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, o.effects, &sp238SAdmin{}, emergency)
	require.NoError(t, err)
	otherHost.supply, otherHost.positions, otherHost.fences = &sp238SSupply{}, &sp238SPositions{}, &sp238SFences{}
	require.ErrorIs(t, otherHost.VerifySetupTransition(context, other, "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame), ErrSetupTransition,
		"a closure plan that is neither of the two")
	rootAfter, journalAfter := o.m.state()
	require.Equal(t, rootBefore, rootAfter, "the host reads only")
	require.Equal(t, journalBefore, journalAfter)

	// The arguments.
	otherToken := sp238NewCEB(t, "OTHER-abcdef", 1, string(ceb.body.closurePlan), nil)
	inactive := view("SETUP")
	inactive.activation = "WindDownDeny"
	for label, e := range map[string]error{
		"no context":                            host.VerifySetupTransition(nil, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame),
		"an unknown transition":                 host.VerifySetupTransition(context, view("SETUP"), "REQUALIFYING", []setupPhaseEvidence{ready}, sealFrame),
		"no phase evidence":                     host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", nil, sealFrame),
		"two phases for the seal":               host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready, ready}, sealFrame),
		"one phase for the open":                host.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{sealed}, openFrame),
		"the open's phases in another order":    host.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{quiescent, sealed}, openFrame),
		"the seal's phase offered as readiness": host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{sealed}, sealFrame),
		"no certificate":                        host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, nil),
		"a token that is not Active":            host.VerifySetupTransition(context, inactive, "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame),
		"a commitment of another width":         host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{{ready.binding, commitment[:31]}}, sealFrame),
		"evidence that is no binding":           host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{{[]byte{0xff}, commitment}}, sealFrame),
		"a phase of another CEB epoch": host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED",
			[]setupPhaseEvidence{{sp238SBinding(sp238NewCEB(t, string(token), 2, string(ceb.body.closurePlan), nil), "SETUP_READY_ACK", "SETUP", "", dependencies), commitment}}, sealFrame),
		"a phase of another token": host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED",
			[]setupPhaseEvidence{{sp238SBinding(otherToken, "SETUP_READY_ACK", "SETUP", "", dependencies), commitment}}, sealFrame),
		"a lifecycle the seal does not start from": host.VerifySetupTransition(context, view("SETUP_SEALED"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame),
		"a lifecycle the open does not start from": host.VerifySetupTransition(context, view("SETUP"), "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame),
	} {
		require.Error(t, e, label)
	}
	// A context that is not the evaluated header of this node any more, and a
	// time source with none.
	idle, _ := qualT42Hook(t, o.accounts, core.MetachainShardId, true)
	stale, err := newSetupTransitionHost(approvals, admissions, idle, limits, o.i.ctx.issuer, o.effects, admin, emergency)
	require.NoError(t, err)
	require.Error(t, stale.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame), "no block in execution")

	// The node's own premises, each altered alone and restored.
	installedKey := append([]byte(programmeAuthorityTokenPrefix), token...)
	a := &sp238Activation{t: t}
	for _, c := range []struct {
		label      string
		key, value []byte
		run        func() error
	}{
		{"no installed programme authority sets", installedKey, nil, seal},
		{"installed sets without the Program Administration set", installedKey, a.installation(&o.i.ctx.admission), seal},
		{"no association of the token", append([]byte(registrationAssociationPrefix), token...), nil, seal},
		{"no plane record (open)", []byte(genesisPlaneKey), nil, open},
		{"no plane record (seal)", []byte(genesisPlaneKey), nil, seal},
		{"a plane that is not NORMAL (seal)", []byte(genesisPlaneKey), append([]byte("FAIL_SAFE"), make([]byte, 37)...), seal},
		{"no accumulator of the token on the metachain (open)", append([]byte(openEffectsPrefix), qualRecordFrame(token)...), nil, open},
	} {
		old := qualRegistryValue(t, o.m.meta.store, string(c.key))
		sp238Put(t, o.accounts, c.key, c.value)
		require.Error(t, c.run(), c.label)
		sp238Put(t, o.accounts, c.key, old)
		require.NoError(t, c.run(), "restored after "+c.label)
	}
	// A certificate frame whose one field is no proof; a context that is not
	// the node's evaluated one; and a source that reports open effects, or a
	// root that is not the empty one, for the open.
	require.Error(t, host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, qualRecordFrame([]byte{0xff})), "no proof")
	require.Error(t, host.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, qualRecordFrame(nil)), "an empty proof")
	foreign := *context
	require.ErrorIs(t, host.VerifySetupTransition(&foreign, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame), ErrInactiveHeaderTime,
		"a copy of the context is not the context")
	for label, source := range map[string]*sp238SEffects{
		"one open effect":             {count: 1, root: make([]byte, 32)},
		"zero with another root":      {root: sp226Hash([]byte("root"))},
		"zero with no root":           {},
		"a source that cannot answer": {err: errors.New("no accumulator")},
	} {
		other, hostErr := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, source, admin, emergency)
		require.NoError(t, hostErr)
		other.supply, other.positions, other.fences = &sp238SSupply{}, &sp238SPositions{}, &sp238SFences{}
		require.Error(t, other.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame), label)
		require.Len(t, source.asked, 1, label)
		// DEFECTS 54 (owner decision 74, decision 1 C): the seal asks the same
		// accumulator and is refused by the same answer. (Before the
		// correction this line pinned "the seal does not ask the accumulator".)
		require.Error(t, other.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame), "the seal: %s", label)
		require.Len(t, source.asked, 2, "the seal asked the accumulator: %s", label)
	}
	empty, err := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, &sp238SEffects{root: make([]byte, 32)}, admin, emergency)
	require.NoError(t, err)
	empty.supply, empty.positions, empty.fences = &sp238SSupply{}, &sp238SPositions{}, &sp238SFences{}
	require.NoError(t, empty.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame), "the control: zero and the empty root")

	// The hosts without their sources.
	bare, err := newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, o.i.ctx.issuer, nil, nil, nil)
	require.NoError(t, err)
	require.ErrorIs(t, bare.VerifySetupTransition(context, view("SETUP"), "SETUP_SEALED", []setupPhaseEvidence{ready}, sealFrame), ErrSetupTransition, "no admin verifier")
	require.ErrorIs(t, bare.VerifySetupTransition(context, view("SETUP_SEALED"), "OPEN", []setupPhaseEvidence{sealed, quiescent}, openFrame), ErrSetupTransition, "no accumulator, no emergency head")
	for label, build := range map[string]func() (*setupTransitionHost, error){
		"no time source": func() (*setupTransitionHost, error) {
			return newSetupTransitionHost(approvals, admissions, nil, limits, o.i.ctx.issuer, nil, nil, nil)
		},
		"no sender": func() (*setupTransitionHost, error) {
			return newSetupTransitionHost(approvals, admissions, o.i.w.hook, limits, nil, nil, nil, nil)
		},
		"no limits": func() (*setupTransitionHost, error) {
			return newSetupTransitionHost(approvals, admissions, o.i.w.hook, scopedAuthorityLimits{}, o.i.ctx.issuer, nil, nil, nil)
		},
		"admissions of another codec": func() (*setupTransitionHost, error) {
			return newSetupTransitionHost(&registrationApprovalCodec{source: sp238SCodec(t, o.m.meta.store), codec: approvals.codec}, admissions, o.i.w.hook, limits, o.i.ctx.issuer, nil, nil, nil)
		},
	} {
		_, e := build()
		require.ErrorIs(t, e, ErrSetupTransition, label)
	}
}

// The whole setup sequence on the metachain with every owner rebuilt over the
// committed store at each boundary — after the readiness phase is opened,
// after the shards are credited, after the seal (before its callbacks and
// before any shard acknowledged it), after quiescence is opened, after the
// shards are credited again, and after the open (before its callbacks): a
// restart loses nothing, repeats nothing and admits nothing twice.
//
// Named as what they are: the token-admin state, the emergency head and the
// shards' quiescence source are this world's stubs or test-installed sources
// (no product node has them); the shards' state is produced by the product's
// shard owners on separate stores, joined to the metachain by the test.
func TestQualSP238SSetupSequenceAcrossRestartsOfTheMetachainOwners(t *testing.T) {
	sp238SSetupSequenceAcrossRestarts(t, nil)
}

func TestQualF5NativePreserveSetupSequenceAcrossRestarts(t *testing.T) {
	sp238SSetupSequenceAcrossRestarts(t, []byte("preserve-and-close"))
}

func sp238SSetupSequenceAcrossRestarts(t *testing.T, plan []byte) {
	t.Helper()
	o := sp238SOpsForPlan(t, plan)
	w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
	name := string(token)
	emergency := &sp238SEmergency{}
	var drivers *SetupDrivers
	restart := func() {
		o.commit()
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: o.accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		w.build(gate, o.accounts)
		o.ops, err = NewSetupOperations(ArgsSetupOperations{Origin: w.origin, Registration: o.i.w.candidate.ingress,
			Coordinator: sp238SCoordinator(t, core.MetachainShardId)})
		require.NoError(t, err)
		require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
		require.NoError(t, o.ops.SetOpenEffects(o.effects))
		require.NoError(t, o.ops.SetEmergencyHead(emergency))
		require.NoError(t, o.ops.SetSupplyStateVerifier(w.origin))
		require.NoError(t, o.ops.SetPositionTrackingVerifier(w.origin))
		require.NoError(t, o.ops.SetOpenFenceVerifier(&sp238SFences{}))
		drivers = sp238SDriversOver(t, w.origin, o.accounts)
	}
	seal := [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}
	open := [][]byte{token, o.frame(o.signed("OPEN"))}
	ready := sp238SReady(t, w.ceb)
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	quiescent := sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))

	// The readiness phase opened; restart; it is still open and still unfunded twice.
	transfers := w.open("SETUP_READY_ACK")
	restart()
	o.refused("no shard acknowledged, after a restart", o.ops.Seal, issuer, seal)
	var shards []*sp238SSetupShard
	for id := uint32(0); id < 3; id++ {
		shards = append(shards, w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) }))
	}
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, ready), sp238SItemKey(setupReadinessStatePrefix, ready)
	for _, s := range shards {
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		// A readiness callback applied to its leg, by the rebuilt driver.
		_, err := drivers.Outcome(sp237Callback(s.shard, s.outputs[0]))
		require.NoError(t, err)
		restart()
	}

	// The seal by the rebuilt operations; restart before any callback or
	// acknowledgement of it.
	output, err := o.run(o.ops.Seal, issuer, seal, 1000)
	require.NoError(t, err)
	sealCalls := sp232Transfers(output)
	require.Len(t, sealCalls, 3)
	restart()
	require.Equal(t, sp238SLifecycle(name, 1, "SETUP_SEALED"), o.lifecycle(), "the seal survives the restart")
	o.refused("the seal a second time, after a restart", o.ops.Seal, issuer, seal)
	o.refused("the open before any shard sealed, after a restart", o.ops.Open, issuer, open)
	// The seal's leg of one shard is redriven by the rebuilt driver: the same call.
	redriven, _, err := drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 1}), 1000)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, string(sealCalls[1].Data), string(again[0].Data), "the redriven seal call is the same call")
	o.commit()

	// Quiescence opened; restart; every shard seals and gives both.
	quiescenceCalls := w.open("DRWAQuiescenceAck")
	restart()
	sealAck := sp238SItemKey(convergenceAckPrefix, sealed)
	qAck, qState := sp238SItemKey(convergenceAckPrefix, quiescent), sp238SItemKey(setupQuiescenceStatePrefix, quiescent)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 13, func(s *sp238SSetupShard) {
			function := s.setup(true).Function()
			s.deliver(function, transfers[id])
			s.deliver(s.sealOwner(s.setup(false)).Function(), sealCalls[id])
			s.deliver(function, quiescenceCalls[id])
		})
		// The seal's callback of this shard, by the rebuilt driver.
		_, err = drivers.Outcome(sp237Callback(id, s.outputs[1]))
		require.NoError(t, err, "shard %d: the seal's callback after a restart", id)
		require.NoError(t, w.present("SETUP_SEALED", s, sealAck, w.sealExtra(s)), "shard %d seal", id)
		restart()
		if id == 2 {
			o.refused("sealed everywhere, quiescence of one shard missing, after a restart", o.ops.Open, issuer, open)
		}
		require.NoError(t, w.present("DRWAQuiescenceAck", s, qAck, [][]byte{s.evidence(t, qState)}), "shard %d quiescence", id)
		restart()
	}

	if bytes.Equal(w.ceb.body.closurePlan, []byte("preserve-and-close")) {
		// The factory uses the same original native SetupOrigin for both
		// state predicates. Measure the exact already-credited all-shard source
		// on this normal restart world; no additional phase, state or proof is
		// constructed for the comparison.
		meter := &sp237Meter{AccountsAdapter: o.accounts}
		measuredGate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, measuredGate.InstallCEBDecoder())
		w.build(measuredGate, meter)
		view := lifecycleReadView{token: token, cebEpoch: 1, cebHash: w.ceb.hash, closurePlan: w.ceb.body.closurePlan}
		require.Equal(t, []byte("preserve-and-close"), view.closurePlan)
		root, journal := w.state()
		separate := meter.measure(t, func() error {
			require.NoError(t, w.origin.VerifyOpenSupplyState(token, 1, w.ceb.hash))
			return w.origin.VerifyOpenPositionTracking(token, 1, w.ceb.hash)
		})
		joint := meter.measure(t, func() error {
			host := &setupTransitionHost{supply: w.origin, positions: w.origin}
			return host.verifyOpenState(view)
		})
		after, afterJournal := w.state()
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.Zero(t, separate.Writes)
		require.Zero(t, joint.Writes)
		require.Equal(t, separate.Loads, 2*joint.Loads)
		require.Equal(t, separate.Reads, 2*joint.Reads)
		require.Equal(t, separate.ReadBytes, 2*joint.ReadBytes)
		t.Logf("NATIVE_OPEN_SEAL_PAIR separate=%+v gas=%d shared=%+v gas=%d", separate, sp238CarrierPriced(separate), joint, sp238CarrierPriced(joint))
		restart()

	}

	// The open by the rebuilt operations; restart before its callbacks.
	output, err = o.run(o.ops.Open, issuer, open, 1000)
	require.NoError(t, err)
	openCalls := sp232Transfers(output)
	require.Len(t, openCalls, 3)
	restart()
	require.Equal(t, sp238SLifecycle(name, 1, "OPEN"), o.lifecycle(), "the open survives the restart")
	o.refused("the open a second time, after a restart", o.ops.Open, issuer, open)
	o.refused("a seal after the open, after a restart", o.ops.Seal, issuer, seal)
	// OPEN's leg of one shard is redriven by the rebuilt driver: the same call.
	redriven, _, err = drivers.Drive(sp238SDrive("DRWARedriveLifecycleSeal", token, []byte{0, 0, 0, 2}), 1000)
	require.NoError(t, err)
	again = sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, string(openCalls[2].Data), string(again[0].Data), "the redriven OPEN call is the same call")
}
