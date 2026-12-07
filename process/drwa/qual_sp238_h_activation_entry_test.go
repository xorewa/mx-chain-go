package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// sp238Entry is the metachain in Lane E's lease world, with a token as its
// registration, the installation of its programme authority sets and the
// acknowledgement of its bootstrap state by every shard leave it, and one
// signed original transaction: DRWAActivateProgram. The transaction runs
// through the world's real processor, system VM and ESDT contract, under its
// lease, into the product's activation entry.
type sp238Entry struct {
	t        *testing.T
	r        *sp238Registration
	token    []byte
	ceb      *sp238CEB
	binding  []byte
	phaseKey []byte
	// alter changes the seeded state or the call, before the world is built.
	seed func(e *sp238Entry, accounts state.AccountsAdapter)
	// frame, when set, replaces the certificate frame of the call.
	frame func(e *sp238Entry, good []byte) []byte
	// credited is the number of shards the seeded phase record credits.
	credited int
	gas      uint64
	// activation, when set, is the Activation record the seed left instead
	// of BootstrapDeny.
	activation []byte
	// counterSeeded says the seed left a class counter of the token.
	counterSeeded bool
	// leaseRefuses says the refusal is the lease path's own, before the
	// entry (a relayed original): an execution failure, not the entry's
	// denial.
	leaseRefuses bool
	// issuer, when set, is the issuer the token's intent names instead of
	// the world's sender: the world's sender is then not the issuer.
	issuer []byte
	// rawData, when set, replaces the transaction's whole data: it is given
	// the exact activation's data.
	rawData func(e *sp238Entry, good []byte) []byte
	// args are the entry's own arguments; entryArgs, when set, alters them
	// before the entry is created.
	args      ArgsActivationIngress
	entryArgs func(e *sp238Entry, args *ArgsActivationIngress)
	// txValue is the value the transaction carries.
	txValue int64
	// data is the activation transaction's data, built by plant.
	data []byte
	// family, when set, is the token family of the intent.
	family string
	// nativeFTTarget equips an ordinary FT fixture with its complete mandatory target.
	nativeFTTarget bool
	// expiry, when not zero, is the consumed intent's expiry (header
	// milliseconds); the world's header time is 1000.
	expiry uint64
	// plan, when set, is the consumed intent's closure plan.
	plan string
	// decisionExpiry, when not zero, is the expiry of the admission
	// decision embedded in the intent and stored for the programme.
	decisionExpiry uint64
	// credit, when set, replaces the planted phase record: it creates and
	// credits the phase over the world's own metachain store.
	credit func(e *sp238Entry, accounts state.AccountsAdapter, tr convergenceTransition)
	// hostOver, when set, builds the host the entry completes on.
	hostOver func(e *sp238Entry, phase *BootstrapReadinessOrigin) convergenceHost
}

func (e *sp238Entry) put(accounts state.AccountsAdapter, key, value []byte) {
	sp238Put(e.t, accounts, key, value)
}

// certificates are the three certificates of the activation, for the block's
// time (1000), signed by the world's rosters.
func (e *sp238Entry) certificates(genesisHash []byte) []byte {
	ctx := e.r.ctx
	a := &sp238Activation{t: e.t, w: &sp238Verifier{t: e.t, ctx: ctx, keys: e.r.keys}, token: e.token}
	s := sp238Signed{domain: ctx.network, scope: ctx.admission.scope, token: e.token, intentID: ctx.intentID,
		commitment: []byte("off-chain-evidence-commitment"), genesisHash: genesisHash, notBefore: 950, until: 1040}
	return qualRecordFrame(a.certificate(0, s), a.certificate(1, s), a.certificate(2, s))
}

func (c *sp238CEB) activationMaterials() []byte {
	return qualRecordFrame(c.materials[len(c.body.authorities):]...)
}

// sp238EntryDefaults sets what sp238EntryNew sets before the world exists.
func (e *sp238Entry) defaults(t *testing.T) {
	e.t = t
	if e.token == nil {
		e.token = []byte("TOKEN-abcdef")
	}
	if e.credited == 0 {
		e.credited = 3
	}
}

// plant seeds a registration world's state with the token as registration
// leaves it, ready for its activation, and builds the activation's data
// (e.data). It is the seeding step of sp238EntryNew, usable by another
// world's builder that seeds a registration world (Lane T's block world).
func (e *sp238Entry) plant(r *sp238Registration, accounts state.AccountsAdapter) {
	t := e.t
	e.r = r
	ctx, manager := r.ctx, ReservedManagerAddress()
	codec := sp238CEBCodec(t)
	if e.issuer != nil || e.family != "" || e.expiry != 0 || e.plan != "" || e.decisionExpiry != 0 {
		intent := qualA38Split(ctx.intentBody)
		if e.issuer != nil {
			// The same programme and scope, with another account as issuer:
			// its admission decision, its intent, and their identities.
			scope := ctx.admission.scope
			decision := qualRecordFrame(scope, e.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"),
				qualScopedHash("VERSION", scope, nil, ctx.admission.body), qualA38U64(5000))
			e.put(accounts, append([]byte(scopedAdmissionPrefix+"decision@"), qualScopedHash("DECISION", scope, e.issuer, []byte("decision-1"))...), decision)
			intent[1], intent[10] = e.issuer, decision
			ctx.issuer = e.issuer
		}
		if e.decisionExpiry != 0 {
			// The same issuer, programme and scope; only the decision's
			// expiry differs.
			scope := ctx.admission.scope
			decision := qualRecordFrame(scope, ctx.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"),
				qualScopedHash("VERSION", scope, nil, ctx.admission.body), qualA38U64(e.decisionExpiry))
			e.put(accounts, append([]byte(scopedAdmissionPrefix+"decision@"), qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1"))...), decision)
			intent[10] = decision
		}
		if e.family != "" {
			intent[4] = []byte(e.family)
		}
		if e.expiry != 0 {
			intent[15] = qualA38U64(e.expiry)
		}
		if e.plan != "" {
			intent[13] = []byte(e.plan)
		}
		ctx.intentBody = qualRecordFrame(intent...)
		ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
		ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))
	}
	// As registration leaves the token.
	e.put(accounts, append([]byte(registrationIntentPrefix), ctx.intentID...), qualRecordFrame(ctx.intentBody, []byte("CONSUMED"), e.token))
	e.put(accounts, append([]byte(registrationAssociationPrefix), e.token...), qualRecordFrame(e.token, ctx.intentID, ctx.intentHash, ctx.intentBody, manager))
	e.put(accounts, append([]byte(registrationActivationPrefix), e.token...), qualRecordFrame(e.token, ctx.intentID, []byte("BootstrapDeny")))
	e.put(accounts, append([]byte(registryMemberKeyPrefix), e.token...), []byte{1})
	// As the metachain genesis leaves the node.
	e.put(accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), bytes.Repeat([]byte{9}, 32)...))
	classes, err := encodeActionClasses(codec, sp238TestClasses())
	require.NoError(t, err)
	e.put(accounts, []byte(actionClassesKey), classes)
	// As the installation of the intent's programme authority sets leaves it.
	a := &sp238Activation{t: t}
	e.put(accounts, append([]byte(programmeAuthorityTokenPrefix), e.token...), a.installation(&ctx.admission, &ctx.pa))
	for _, set := range []*registrationApprovalAuthority{&ctx.admission, &ctx.pa} {
		e.put(accounts, append([]byte(programmeAuthoritySetPrefix), set.bodyHash...), set.body)
	}
	// The bootstrap readiness phase, as registration created it and the
	// presenter credited it: the phase record with its entries.
	intent, err := codec.decodeIntentRecord(ctx.intentID, qualRecordFrame(ctx.intentBody, []byte("CONSUMED"), e.token))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 8})
	require.NoError(t, err)
	tr, err := bootstrapReadinessTransition(codec, bodies, e.token, intent, manager, 3)
	require.NoError(t, err)
	key, binding, err := (&convergenceRecords{codec: codec, maxShards: 3}).encode(tr)
	require.NoError(t, err)
	e.phaseKey, e.binding = key, binding
	if e.credit == nil {
		bitmap, entries := []byte{0}, make([][]byte, 3)
		for i := 0; i < e.credited; i++ {
			bitmap[0] |= 1 << uint(i)
			entries[i] = qualA38Hash([]byte{byte(i), 'e'})
		}
		acks := qualRecordFrame(entries...)
		e.put(accounts, key, qualRecordFrame(binding, []byte("PENDING"), bitmap, acks, qualA38Hash(qualRecordFrame(binding, bitmap, acks))))
	}

	family, err := core.ConvertESDTTypeToUint32(string(intent.body.requestedTokenFamily))
	require.NoError(t, err)
	e.ceb = sp238NewCEB(t, string(e.token), 1, string(intent.body.closurePlan), func(b *cebBody) {
		b.tokenType = family
		b.programID = bytes.Clone(intent.body.programID)
		if e.nativeFTTarget {
			roles := []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}
			b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
				roles[0]: {b.supplyOrigin}, roles[1]: {b.supplyOrigin},
			}, roles...)
			flags := tokenAdminFlags(vm.DRWATokenAdminRecord{CanAddSpecialRoles: true})
			b.expectedTokenAdminStateHash = sp238AdminHash(b.token, 1, manager, core.FungibleESDT, flags, b.tokenAdminRoleBindings, 3)
		}
		b.authorities = []cebAuthority{
			{ctx.admission.role, ctx.admission.setID, binary.BigEndian.Uint64(ctx.admission.version), ctx.admission.bodyHash},
			{ctx.pa.role, ctx.pa.setID, binary.BigEndian.Uint64(ctx.pa.version), ctx.pa.bodyHash}}
	})
	frame := e.certificates(e.ceb.hash)
	if e.frame != nil {
		frame = e.frame(e, frame)
	}
	e.data = []byte(vm.DRWAActivationFunction + "@" + hexEncode(e.token) + "@" + hexEncode(e.ceb.raw) + "@" + hexEncode(frame) + "@" + hexEncode(e.ceb.activationMaterials()))
	if e.rawData != nil {
		e.data = e.rawData(e, e.data)
	}
	if e.seed != nil {
		e.seed(e, accounts)
	}
	if e.credit != nil {
		e.credit(e, accounts, tr)
	}
}

// install creates the node's owners over the world's store and installs the
// activation entry. It is the second step of sp238EntryNew.
func (e *sp238Entry) install() {
	t := e.t
	var err error
	// The node's owners over the world's store.
	ingress := e.r.install()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	store := e.r.w.store
	phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: 4096,
		FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, Shards: 3})
	require.NoError(t, err)
	codec, err := newRegistrationRecords(store, m, h, 4096)
	require.NoError(t, err)
	fixture := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	var host convergenceHost
	if e.hostOver != nil {
		host = e.hostOver(e, phase)
	} else {
		host, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: fixture.reader,
			Block:  &sp223Block{epoch: e.r.w.header.Epoch, hash: fixture.bHash, header: fixture.w.Consumer},
			Limits: RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, EvidenceBytes: 1 << 20,
			Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: phase}})
		require.NoError(t, err)
	}
	if e.gas == 0 {
		e.gas = 4000000
	}
	funding, fundingErr := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: h,
		Block:  &sp223Block{epoch: e.r.w.header.Epoch, hash: fixture.bHash, header: fixture.w.Consumer},
		Prices: &sp238ActivationPrices{}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, fundingErr)
	replication, replicationErr := NewActivationStateOrigin(phase, funding)
	require.NoError(t, replicationErr)
	require.NoError(t, replication.SetDependencyLimits(sp223Ample()))
	e.args = ArgsActivationIngress{Registration: ingress, Phase: phase, Coordinator: sp238SCoordinator(t, core.MetachainShardId), Host: host, Gas: e.gas, Total: 4, Ordinary: 2, Protected: 2,
		Replication: replication, MaxGasLimitPerTx: func(uint32) uint64 { return 600000000 }}
	if e.entryArgs != nil {
		e.entryArgs(e, &e.args)
	}
	activation, err := NewActivationIngress(e.args)
	require.NoError(t, err)
	e.r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{vm.DRWAActivationFunction: activation.Operation()}}
}

func sp238EntryNew(t *testing.T, e *sp238Entry) *sp238Entry {
	t.Helper()
	e.defaults(t)
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(e.txValue), certificates: &sp238Certificates{}, intentGas: 5000000}
	sp238WorldFrom(t, base, e.plant, func(*sp238Registration) []byte { return e.data })
	e.install()
	return e
}

func (e *sp238Entry) value(key []byte) []byte { return e.r.system(key) }

// The activation of a registered token from its signed original transaction:
// through the real processor, system VM and ESDT contract, under the lease,
// the product's entry completes the token's bootstrap readiness phase and
// writes, in the same journal, Activation Active with the phase's commitment,
// the genesis CEB as epoch 1 and current, lifecycle SETUP and the counters of
// the committed token-subject classes.
func TestQualSP238ActivationFromTheOriginalTransaction(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	ctx := e.r.ctx
	entries := qualRecordFrame(qualA38Hash([]byte{0, 'e'}), qualA38Hash([]byte{1, 'e'}), qualA38Hash([]byte{2, 'e'}))
	commitment := qualA38Hash(qualRecordFrame(e.binding, []byte{7}, entries))
	epoch := qualA38U64(1)
	require.Equal(t, qualRecordFrame(e.token, ctx.intentID, []byte("Active"), commitment), e.value(append([]byte(registrationActivationPrefix), e.token...)),
		"Active, with the completed phase's commitment")
	require.Equal(t, e.ceb.raw, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...)), "the genesis CEB as epoch 1")
	require.Equal(t, qualRecordFrame(epoch, e.ceb.hash), e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)), "current")
	require.Equal(t, qualRecordFrame(e.token, epoch, []byte("SETUP")), e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)))
	subject := qualRecordFrame([]byte{1}, e.token)
	for _, class := range []string{"TEST_TOKEN_CLASS_A", "TEST_TOKEN_CLASS_B"} {
		key := append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte(class))...)
		require.Equal(t, make([]byte, 8), e.value(key), class)
	}
	for _, class := range []string{"TEST_ROOT_CLASS", "TEST_NETWORK_CLASS"} {
		key := append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte(class))...)
		require.Empty(t, e.value(key), class)
	}
	phase := qualA38Split(e.value(e.phaseKey))
	require.Equal(t, "COMPLETE", string(phase[1]))
	// The intent and the association are as registration left them.
	require.Equal(t, qualRecordFrame(ctx.intentBody, []byte("CONSUMED"), e.token), e.value(append([]byte(registrationIntentPrefix), ctx.intentID...)))
}

// refused runs the world's transaction and requires that the activation did
// not take place: the token is still BootstrapDeny, no genesis CEB, no
// lifecycle record, no counter, the phase still PENDING.
func (e *sp238Entry) refused(label string) {
	e.t.Helper()
	code, err := e.r.run()
	if e.leaseRefuses {
		// Refused before the lease, by the lease path itself, as a request
		// the node does not admit (DEFECTS 24a).
		require.Equal(e.t, vmcommon.UserError, code, label)
		require.ErrorIs(e.t, err, process.ErrTransactionNotExecutable, label)
	} else {
		// An ordinary denial of the call: a user error, no processor error.
		require.Equal(e.t, vmcommon.UserError, code, "%s: err=%v", label, err)
		require.NoError(e.t, err, label)
	}
	require.Empty(e.t, e.r.w.results(), "%s: nothing is handed on", label)
	ctx := e.r.ctx
	epoch := qualA38U64(1)
	expected := qualRecordFrame(e.token, ctx.intentID, []byte("BootstrapDeny"))
	if e.activation != nil {
		expected = e.activation
	}
	require.Equal(e.t, expected, e.value(append([]byte(registrationActivationPrefix), e.token...)), label)
	require.Empty(e.t, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...)), label)
	require.Empty(e.t, e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)), label)
	require.Empty(e.t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), label)
	subject := qualRecordFrame([]byte{1}, e.token)
	if !e.counterSeeded {
		require.Empty(e.t, e.value(append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte("TEST_TOKEN_CLASS_A"))...)), label)
	}
	require.Empty(e.t, e.value(append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(ctx.network, subject, []byte("TEST_TOKEN_CLASS_B"))...)), label)
	if phase := e.value(e.phaseKey); len(phase) != 0 {
		require.Equal(e.t, "PENDING", string(qualA38Split(phase)[1]), label)
	}
}

// "No partial or unverified acknowledgement may advance activation", and no
// activation without each of its other preconditions: every case leaves the
// token in BootstrapDeny with no genesis effect.
func TestQualSP238ActivationRefusedThroughTheProcessor(t *testing.T) {
	for label, e := range map[string]*sp238Entry{
		// The phase.
		"two of three shards acknowledged": {credited: 2},
		"one shard acknowledged":           {credited: 1},
		"no phase":                         {seed: func(e *sp238Entry, accounts state.AccountsAdapter) { e.put(accounts, e.phaseKey, nil) }},
		"a phase record whose commitment is not its entries'": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			entries := qualRecordFrame(qualA38Hash([]byte{0, 'e'}), qualA38Hash([]byte{1, 'e'}), qualA38Hash([]byte{2, 'e'}))
			e.put(accounts, e.phaseKey, qualRecordFrame(e.binding, []byte("PENDING"), []byte{7}, entries, qualA38Hash([]byte("other"))))
		}},
		// The certificates.
		"no certificate frame": {frame: func(*sp238Entry, []byte) []byte { return nil }},
		"two certificates":     {frame: func(_ *sp238Entry, good []byte) []byte { return qualRecordFrame(qualA38Split(good)[:2]...) }},
		"certificates of another genesis CEB": {frame: func(e *sp238Entry, _ []byte) []byte {
			return e.certificates(qualA38Hash([]byte("another genesis")))
		}},
		"slots exchanged": {frame: func(_ *sp238Entry, good []byte) []byte {
			f := qualA38Split(good)
			return qualRecordFrame(f[1], f[0], f[2])
		}},
		// The node's state.
		"the token is already Active": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.activation = qualRecordFrame(e.token, e.r.ctx.intentID, []byte("Active"), qualA38Hash([]byte("an earlier commitment")))
			e.put(accounts, append([]byte(registrationActivationPrefix), e.token...), e.activation)
		}},
		"the token is not registered": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, append([]byte(registrationAssociationPrefix), e.token...), nil)
		}},
		"the sets are not installed": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, append([]byte(programmeAuthorityTokenPrefix), e.token...), nil)
		}},
		"genesis committed no class list": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) { e.put(accounts, []byte(actionClassesKey), nil) }},
		"no plane record":                 {seed: func(e *sp238Entry, accounts state.AccountsAdapter) { e.put(accounts, []byte(genesisPlaneKey), nil) }},
		"the token is no registry member": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, append([]byte(registryMemberKeyPrefix), e.token...), nil)
		}},
		"a class counter of the token already exists": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			subject := qualRecordFrame([]byte{1}, e.token)
			e.counterSeeded = true
			e.put(accounts, append([]byte(governedActionPrefix+"nonce@"), qualRecordFrame(e.r.ctx.network, subject, []byte("TEST_TOKEN_CLASS_A"))...), qualA38U64(3))
		}},
		"an active set of the token already exists": {seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			e.put(accounts, append([]byte(governedActionPrefix+"active@"), qualRecordFrame(e.r.ctx.network, e.token)...), []byte("active set"))
		}},
		// The price.
		"an activation priced above the call's gas": {gas: 70000000},
	} {
		sp238EntryNew(t, e).refused(label)
	}
}

// The submitter (owner decisions 68 and 70, initial synthetic qualification
// only): only the issuer the consumed intent names. The world's sender is
// that issuer in every other test of this file. Here the token's intent
// names another account as issuer, so the same valid call, with valid
// certificates, comes from an account that is not the issuer: refused.
// Holding the certificates gives no standing to submit.
func TestQualSP238ActivationRefusedFromAnAccountThatIsNotTheIssuer(t *testing.T) {
	// Through the processor: the token's intent names another account; the
	// world's sender submits the exact valid call with valid certificates.
	sp238EntryNew(t, &sp238Entry{issuer: bytes.Repeat([]byte{0x42}, 32)}).refused("the sender is not the intent's issuer")

	e := sp238EntryNew(t, &sp238Entry{})
	intent, err := sp238CEBCodec(t).decodeIntentRecord(e.r.ctx.intentID, qualRecordFrame(e.r.ctx.intentBody, []byte("CONSUMED"), e.token))
	require.NoError(t, err)
	input := func(caller []byte) *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller}}
	}
	require.True(t, leaseSubmitterIsIssuer(input(intent.body.issuer), intent), "the issuer")
	other := bytes.Clone(intent.body.issuer)
	other[len(other)-1] ^= 1
	require.False(t, leaseSubmitterIsIssuer(input(other), intent), "another account")
	require.False(t, leaseSubmitterIsIssuer(input(intent.body.issuer[:31]), intent), "a short address")
	require.False(t, leaseSubmitterIsIssuer(input(intent.body.issuer), nil), "no intent")
	require.False(t, leaseSubmitterIsIssuer(nil, intent), "no call")
	contract := make([]byte, 32)
	copy(contract[10:], intent.body.issuer[10:])
	contractIntent := *intent
	contractIntent.body.issuer = contract
	require.True(t, core.IsSmartContractAddress(contract))
	require.False(t, leaseSubmitterIsIssuer(input(contract), &contractIntent), "a contract, even when the intent names it")
}

// Relayed submissions (owner decision 70: "Retain the existing refusal of
// relayed submissions … Record this as an explicit limitation, not as final
// architecture compliance"). The exact valid activation, with the issuer as
// inner sender and valid certificates, carried by a relayed original
// transaction that native validation admitted, is refused before the entry:
// the lease is not issued for a relayed original. The same world with a
// direct original is the positive test of this file.
func TestQualSP238RelayedActivationIsRefused(t *testing.T) {
	closingLeaseRelayedOriginal = true
	defer func() { closingLeaseRelayedOriginal = false }()
	e := sp238EntryNew(t, &sp238Entry{})
	closingLeaseRelayedOriginal = false
	require.NotEmpty(t, e.r.w.tx.RelayerAddr, "the original is relayed")
	require.NotEmpty(t, e.r.w.tx.RelayerSignature)
	require.Equal(t, e.r.ctx.issuer, e.r.w.tx.SndAddr, "its inner sender is the intent's issuer")
	e.leaseRefuses = true
	e.refused("a relayed original with the issuer as inner sender")
}

// Guarded submissions (owner decisions 68 and 70: "preserve native guarded
// authentication"). The issuer's transaction names a guardian and carries
// the guarded option and both signatures; native validation admits it, the
// lease binds the call to the transaction's own guardian, and the entry
// finds the caller to be the intent's issuer: the activation takes place as
// from a direct transaction. The guardian is not the submitter.
func TestQualSP238GuardedActivationFromTheIssuerIsAdmitted(t *testing.T) {
	closingLeaseGuardedOriginal = true
	defer func() { closingLeaseGuardedOriginal = false }()
	e := sp238EntryNew(t, &sp238Entry{})
	closingLeaseGuardedOriginal = false
	tx := e.r.w.tx
	require.NotEmpty(t, tx.GuardianAddr, "the original names a guardian")
	require.NotEmpty(t, tx.GuardianSignature)
	require.NotZero(t, tx.Options&2, "and carries the guarded option")
	require.Equal(t, e.r.ctx.issuer, tx.SndAddr, "its sender is the intent's issuer")
	require.NotEqual(t, tx.SndAddr, tx.GuardianAddr)
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
	require.Len(t, fields, 4)
	require.Equal(t, "Active", string(fields[2]))
}

// DEFECTS item 24a: a deterministic refusal is a denial of the call. When the
// node's retained-record budget (D07) has no room for the activation's own
// records, the entry refuses before the owner's write: a user error, no
// processor error, the token still in BootstrapDeny, nothing handed on.
func TestQualSP238ActivationWithoutBudgetIsADenial(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		// The budget record: retained records at the node's limit (1000).
		budget := make([]byte, 32)
		binary.BigEndian.PutUint64(budget, 1000)
		binary.BigEndian.PutUint64(budget[8:], 1<<19)
		e.put(accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
	}})
	e.refused("the retained-record budget has no room")
	require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)))
}

// Owner decision 77, the in-write remainder: the retained writes of an
// activation are its own four records and, last, the phase's parent receipt,
// charged by the convergence host to the same budget. Wherever the budget
// ends between them, the activation is a denial; with room for all of them
// it succeeds. No budget state gives the fatal class.
func TestQualSP238ActivationIsADenialWhereverTheBudgetEnds(t *testing.T) {
	outcomes := map[uint64]vmcommon.ReturnCode{}
	for used := uint64(990); used <= 1000; used++ {
		used := used
		e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
			budget := make([]byte, 32)
			binary.BigEndian.PutUint64(budget, used)
			binary.BigEndian.PutUint64(budget[8:], 1<<19)
			e.put(accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
		}})
		budgetBefore := bytes.Clone(e.value([]byte(scopedAdmissionPrefix + "budget")))
		code, err := e.r.run()
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "records in use: %d", used)
		require.NoError(t, err, "records in use: %d", used)
		require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, "records in use: %d", used)
		outcomes[used] = code
		if code == vmcommon.UserError {
			require.Equal(t, qualRecordFrame(e.token, e.r.ctx.intentID, []byte("BootstrapDeny")),
				e.value(append([]byte(registrationActivationPrefix), e.token...)))
			require.Equal(t, budgetBefore, e.value([]byte(scopedAdmissionPrefix+"budget")), "no protected retained charge on an ordinary denial")
			require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)))
			require.Empty(t, e.r.w.results())
		}
	}
	// Eight new records: three of the activation's own (Active replaces
	// BootstrapDeny), the parent receipt, three dependency records and the
	// initial funding record.
	require.Equal(t, vmcommon.Ok, outcomes[992])
	require.Equal(t, vmcommon.UserError, outcomes[993], "one record short of the complete initial activation")
	require.Equal(t, vmcommon.UserError, outcomes[1000])
	for used := uint64(990); used < 992; used++ {
		require.Equal(t, vmcommon.Ok, outcomes[used])
	}
}

// A token registered while its intent was valid and activated after the
// intent's expiry: the state is as registration leaves it, the consumed
// intent's expiry is one millisecond before the header time of the activation.
// The activation succeeds and the token becomes Active with its lifecycle
// record, just as when the expiry equals the header time. The expiry of a
// consumed intent no longer bounds activation.
func TestQualSP238ActivationAfterTheIntentsExpiryIsAllowed(t *testing.T) {
	const headerTime = 1000
	activation := func(e *sp238Entry) string {
		return string(qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))[2])
	}

	expired := sp238EntryNew(t, &sp238Entry{expiry: headerTime - 1})
	require.Equal(t, uint64(headerTime), uint64(expired.r.w.header.TimestampMs))
	root, _ := qualSP224State(t, expired.r.w.store)
	code, err := expired.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, "Active", activation(expired))
	require.Equal(t, qualRecordFrame(expired.token, qualA38U64(1), []byte("SETUP")), expired.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(expired.token)...)))
	require.NoError(t, expired.r.w.store.RevertToSnapshot(0))
	after, _ := qualSP224State(t, expired.r.w.store)
	require.Equal(t, root, after)

	atExpiry := sp238EntryNew(t, &sp238Entry{expiry: headerTime})
	code, err = atExpiry.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, "Active", activation(atExpiry))
}

// The activation's read-only retained write and original price are one
// plan. A native schedule update between planning and the original journal's
// funding must refuse rather than substitute a new reserve. With the exact
// admitted schedule, the original funding owner retains that exact write.
func TestQualF5SP238InitialFundingKeepsExactAdmittedPrice(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{})
	o := e.args.Replication
	old := sp279Schedule(map[string]CarrierPrice{ActivationStateCarrierClass: sp279Old})
	next := sp279Schedule(map[string]CarrierPrice{ActivationStateCarrierClass: sp279New})
	notifier := &sp279Notifier{schedule: old}
	prices, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	o.funding.args.Prices = prices
	store := e.r.w.store
	root, journal := qualSP224State(t, store)
	plan, err := o.initialPlan(e.token, e.ceb.raw, e.ceb.activationMaterials(), sp238ActivationTotal)
	require.NoError(t, err)
	view, err := newActivationPreflightReads(store)
	require.NoError(t, err)
	require.NotNil(t, view)
	cachedPlan, err := o.initialPlanWithReads(e.token, e.ceb.raw, e.ceb.activationMaterials(), sp238ActivationTotal, view)
	require.NoError(t, err)
	require.Equal(t, plan, cachedPlan, "the original independent owners plan the exact same retained writes")

	// The completion owner's independent preflight still accepts the same
	// exact retained-prefix plan as its unchanged-native-observation path.
	// This is its read-only charge predicate, not completion of the phase.
	completing, ok := e.args.Host.(*ConvergenceHost)
	require.True(t, ok)
	require.NoError(t, completing.admitsCompletion(e.binding, plan.writes()...))
	require.NoError(t, completing.admitsCompletionWithReads(e.binding, view, plan.writes()...))
	require.NoError(t, view.unchanged())
	account, err := o.phase.codec.state.systemAccount()
	require.NoError(t, err)
	read, err := view.readFor(o.phase.codec, account)
	require.NoError(t, err)
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	held, err := read(budgetKey)
	require.NoError(t, err)
	require.Equal(t, e.value(budgetKey), held)

	// Exercise ordinary native storage availability separately from admission.
	// A missing reusable stamp retains the independent native read; a native
	// read error is not retained as an absent value.
	sentinel := errors.New("native activation read unavailable")
	unavailable, err := newActivationPreflightReads(&rootReadFault{AccountsAdapter: store, at: 1, failure: sentinel})
	require.ErrorIs(t, err, sentinel)
	require.Nil(t, unavailable)
	unstamped, err := newActivationPreflightReads(&rootReadFault{AccountsAdapter: store, at: 1})
	require.NoError(t, err)
	require.Nil(t, unstamped)
	require.NoError(t, unstamped.unchanged())
	direct, err := unstamped.readFor(o.phase.codec, account)
	require.NoError(t, err)
	value, err := direct(budgetKey)
	require.NoError(t, err)
	require.Equal(t, held, value)

	rootFaultView, err := newActivationPreflightReads(&rootReadFault{AccountsAdapter: store, at: 2, failure: sentinel})
	require.NoError(t, err)
	require.ErrorIs(t, rootFaultView.unchanged(), sentinel)
	foreignView, err := newActivationPreflightReads(&rootReadFault{AccountsAdapter: store})
	require.NoError(t, err)
	foreignRead, err := foreignView.readFor(o.phase.codec, account)
	require.ErrorIs(t, err, ErrActivationIngress)
	require.Nil(t, foreignRead)

	nativeFault := &sp238FaultStore{AccountsAdapter: store, failRead: 1, failure: sentinel}
	faultCodec, err := newRegistrationRecords(nativeFault, o.phase.codec.marshaller, o.phase.codec.hasher, o.phase.codec.maxBytes)
	require.NoError(t, err)
	faultView, err := newActivationPreflightReads(nativeFault)
	require.NoError(t, err)
	faultAccount, err := faultCodec.state.systemAccount()
	require.NoError(t, err)
	faultRead, err := faultView.readFor(faultCodec, faultAccount)
	require.NoError(t, err)
	value, err = faultRead(budgetKey)
	require.ErrorIs(t, err, sentinel)
	require.Nil(t, value)
	value, err = faultRead(budgetKey)
	require.NoError(t, err)
	require.Equal(t, held, value)
	require.Equal(t, 2, nativeFault.reads)
	value, err = faultRead(budgetKey)
	require.NoError(t, err)
	require.Equal(t, held, value)
	require.Equal(t, 2, nativeFault.reads, "only a successful actual observation may be shared")
	require.NoError(t, faultView.unchanged())
	require.NotEmpty(t, plan.funding.key)
	require.NotEmpty(t, plan.funding.value)
	after, at := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)

	notifier.change(next)
	reservation, err := o.fundInitial(plan, sp238ActivationTotal)
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.Nil(t, reservation)
	// As with all primitive owner failures, the containing native operation
	// rolls the retained prefix back to its original boundary.
	require.NoError(t, store.RevertToSnapshot(journal))
	after, at = qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Empty(t, e.value(plan.funding.key))

	notifier.change(old)
	reservation, err = o.fundInitial(plan, sp238ActivationTotal)
	require.NoError(t, err)
	require.Equal(t, sp279Old, reservation.Price)
	require.Equal(t, uint32(3), reservation.Legs)
	require.Equal(t, sp279Leg(sp279Old), reservation.LegGas)
	require.Equal(t, sp279Total(sp279Old, 3), reservation.Total)
	require.Equal(t, uint64(sp238ActivationTotal)-reservation.Total, reservation.Remaining)
	require.Equal(t, plan.funding.value, e.value(plan.funding.key))
	require.ErrorIs(t, view.unchanged(), ErrActivationIngress, "native writes end the read-only preflight observation")
	stale, err := view.readFor(o.phase.codec, account)
	require.ErrorIs(t, err, ErrActivationIngress)
	require.Nil(t, stale)
	require.NoError(t, store.RevertToSnapshot(journal))
	after, at = qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// Direct original-lease owner coverage of the actual native reader binding.
// The factory test separately verifies the factory supplies that reader.
func TestQualF5NativeFTTargetAtOriginalActivationEntry(t *testing.T) {
	for _, ready := range []bool{true, false} {
		e := &sp238Entry{family: core.FungibleESDT, nativeFTTarget: true}
		e.entryArgs = func(e *sp238Entry, args *ArgsActivationIngress) {
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(e.r.w.store, &marshal.GogoProtoMarshalizer{})
			require.NoError(t, err)
			args.NativeAdminReader = reader
		}
		if ready {
			e.seed = func(e *sp238Entry, accounts state.AccountsAdapter) {
				a, err := accounts.LoadAccount(core.ESDTSCAddress)
				require.NoError(t, err)
				raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{
					OwnerAddress: ReservedManagerAddress(), TokenType: []byte(core.FungibleESDT),
					TokenName: []byte("ProgrammeToken"), TickerName: []byte("TOKEN"), CanAddSpecialRoles: true,
				})
				require.NoError(t, err)
				require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(e.token, raw))
				require.NoError(t, accounts.SaveAccount(a))
			}
		}
		sp238EntryNew(t, e)
		if !ready {
			e.refused("native registered administration record is absent")
			continue
		}
		code, err := e.r.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Equal(t, qualRecordFrame(qualA38U64(1), e.ceb.hash),
			e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)))
	}
}
