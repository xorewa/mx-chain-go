package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// SP2-38: a regulated registration from its signed original transaction to
// the committed-in-journal token, through the real smart-contract processor,
// the real system VM and the real ESDT contract of the lease world, with the
// registration ingress installed on the candidate. The store is seeded with
// what the rows before leave: the reserved manager, the record budget, the
// admission and independent heads with their versions, the admission decision
// and an OPEN intent of the transaction's sender. Rosters, roles, limits and
// the certificate carriage are test values.

// sp238Certificates are the three certificates of the world's call; frame,
// when set, replaces the frame built from them as the third argument.
type sp238Certificates struct {
	admission, possession, independent []byte
	frame                              []byte
}

type sp238Registration struct {
	t            *testing.T
	w            *closingLeaseWorld
	ctx          *registrationApprovalContext
	keys         map[string][]stded.PrivateKey
	creation     []byte
	certificates *sp238Certificates
	supported    bool
	domain       string
	// intentCall makes the world's transaction a bootstrap intent call; the
	// store then holds no intent. bundle, when set, replaces the proof bundle;
	// intentGas is the node's price of an intent's retention.
	intentCall bool
	bundle     []byte
	intentGas  uint64
	// Optional test fixture choice, applied before intent hashing and certificate signing.
	closurePlan []byte
	// Selected only by fixture callers; false preserves the existing trie.
	autoTrie bool
	// call, when set, gives the world's transaction data instead (another
	// lease-bound operation over the same seeded state).
	call  func(r *sp238Registration) []byte
	value *big.Int
	// family is selected before profile, intent and certificate hashing.
	// Empty retains the original fungible fixture.
	family string
}

const sp238Domain = "fixture-domain"

func sp238Put(t *testing.T, accounts state.AccountsAdapter, key, value []byte) {
	t.Helper()
	account, err := accounts.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, accounts.SaveAccount(account))
}

// sp238RegistrationNew builds the world. change may alter the seeded context
// before the transaction is signed (nil: the complete registration).
func sp238RegistrationNew(t *testing.T, value int64, change func(r *sp238Registration, accounts state.AccountsAdapter), plan ...[]byte) *sp238Registration {
	t.Helper()
	return sp238WorldNew(t, false, value, change, plan...)
}

// sp238IntentNew builds the world with a bootstrap intent call as its
// transaction: the same seeded authority state, no intent in the store.
func sp238IntentNew(t *testing.T, value int64, change func(r *sp238Registration, accounts state.AccountsAdapter)) *sp238Registration {
	t.Helper()
	return sp238WorldNew(t, true, value, change)
}

// intentProofs is the proof bundle of the world's intent for the window
// [notBefore, notAfter]: the admission certificate and the possession proof
// are the fixtures' literal messages with this intent's issuer, identity,
// digest, commitment and window in their places; the independent certificate
// is written from the context.
func (r *sp238Registration) intentProofs(notBefore, notAfter uint64) (admission, possession, independent []byte) {
	intent := qualA38Split(r.ctx.intentBody)
	commitment := qualA38Hash(qualRecordFrame(intent[10], intent[12]))
	rebind := func(literal string) [][]byte {
		fields := qualA38Split(qualA126Bytes(r.t, literal))
		fields[5], fields[6], fields[7], fields[8] = r.ctx.issuer, r.ctx.intentID, r.ctx.intentHash, commitment
		fields[10], fields[11] = qualA38U64(notBefore), qualA38U64(notAfter)
		return fields
	}
	a, p := rebind(qualStep1AdmissionM), rebind(qualStep1PAM)
	dependency := qualA38Split(p[9])
	dependency[5] = r.ctx.intentHash
	p[9] = qualRecordFrame(dependency...)
	return qualA38Envelope(qualRecordFrame(a...), r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4),
		qualA38Envelope(qualRecordFrame(p...), r.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4),
		qualA38Envelope(qualA126Message(r.t, r.ctx, notBefore, notAfter), r.keys["REGISTER_TOKEN"], 0, 2, 4)
}

func sp238WorldNew(t *testing.T, intentCall bool, value int64, change func(r *sp238Registration, accounts state.AccountsAdapter), plan ...[]byte) *sp238Registration {
	t.Helper()
	return sp238WorldNewWithTrie(t, intentCall, value, change, false, plan...)
}

func sp238WorldNewWithTrie(t *testing.T, intentCall bool, value int64, change func(r *sp238Registration, accounts state.AccountsAdapter), auto bool, plan ...[]byte) *sp238Registration {
	t.Helper()
	r := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(value), certificates: &sp238Certificates{},
		intentCall: intentCall, intentGas: 5000000, autoTrie: auto}
	if len(plan) != 0 {
		require.Len(t, plan, 1)
		r.closurePlan = bytes.Clone(plan[0])
	}
	return sp238WorldFrom(t, r, change, nil)
}

// sp238WorldFrom builds the world for a prepared value; call, when given,
// supplies the transaction's data over the same seeded state.
func sp238WorldFrom(t *testing.T, r *sp238Registration, change func(r *sp238Registration, accounts state.AccountsAdapter),
	call func(r *sp238Registration) []byte) *sp238Registration {
	t.Helper()
	r.call = call
	r.w = newClosingLeaseWorldWithTrie(t, "", func(sender []byte, accounts state.AccountsAdapter) ([]byte, *big.Int, uint64) {
		_, ctx, keys := qualR3Fixture(t, 5000)
		r.ctx, r.keys = ctx, keys
		ctx.network, ctx.issuer, ctx.manager = []byte(sp238Domain), sender, ReservedManagerAddress()
		if r.family != "" {
			// The all-family census reuses the exact G6 synthetic
			// programme appointment and set bodies from the native
			// enrolment fixture, before any intent/certificate hashing.
			g6 := sp238EnrolAppointmentFor(t, ctx.scopeOwner, nil)
			ctx.programme = bytes.Clone(g6.programme)
			for _, item := range []struct {
				set  *registrationApprovalAuthority
				body []byte
				hash []byte
			}{{&ctx.admission, g6.admission, g6.admissionHash},
				{&ctx.independent, g6.independent, g6.independentHash}} {
				fields := qualA38Split(item.body)
				item.set.body, item.set.bodyHash = bytes.Clone(item.body), bytes.Clone(item.hash)
				item.set.setID, item.set.version = bytes.Clone(fields[1]), bytes.Clone(fields[2])
				item.set.threshold = binary.BigEndian.Uint64(fields[4])
				item.set.members = qualA38Split(fields[5])
				item.set.role = bytes.Clone(qualA38Split(fields[6])[0])
			}
			_, r.keys["REGISTER_TOKEN"] = qualA38Keys(1)
			// The G6 independent roster uses the old fixture's PA keys.
			// Move PA to the old independent test keys, preserving all
			// three disjoint synthetic rosters required by the codec.
			ctx.pa.members, r.keys["PROGRAM_ADMINISTRATION"] = qualA38Keys(2)
		}
		scope := qualRecordFrame(ctx.network, ctx.scopeOwner, ctx.programme)
		ctx.admission.scope, ctx.pa.scope, ctx.independent.scope = scope, scope, scope
		profile := qualA38Split(qualA38Bytes(t, "profile"))
		profile[1], profile[2] = ctx.network, ctx.manager
		if r.family != "" {
			profile[3] = []byte(r.family)
			if r.family != core.FungibleESDT {
				profile[13] = []byte{1}
			}
		}
		ctx.profile = qualRecordFrame(profile...)
		creation := qualA38Split(qualA38Bytes(t, "creation"))
		creation[2] = qualA38Hash(ctx.profile)
		if r.family != "" {
			creation[1] = []byte(r.family)
		}
		r.creation = qualRecordFrame(creation...)
		admissionVersion := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
		independentVersion := qualScopedHash("VERSION", scope, nil, ctx.independent.body)
		decision := qualRecordFrame(scope, sender, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, qualA38U64(5000))
		intent := qualA38Split(ctx.intentBody)
		intent[0], intent[1], intent[5], intent[10] = ctx.network, sender, creation[2], decision
		if r.family != "" {
			intent[2] = ctx.programme
			intent[4] = []byte(r.family)
		}
		if r.closurePlan != nil {
			intent[13] = bytes.Clone(r.closurePlan)
		}
		intent[8] = qualA38Hash(qualRecordFrame([]byte("DRWA/CREATION_PROPERTIES/v1"), creation[2], creation[5]))
		ctx.intentBody = qualRecordFrame(intent...)
		ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), ctx.intentBody))
		ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, ctx.issuer, ctx.programme, intent[3], ctx.intentHash))

		key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
		sp238Put(t, accounts, []byte(reservedManagerKey), ReservedManagerAddress())
		budget := make([]byte, 32)
		// Owner decision 128: the planted budget counts the genesis exempt
		// record planted below (2 records, +49 bytes). Before: 1 record, the
		// budget record's own bytes.
		// Owner decisions 115 and 128 item 1 (Claude A, from Lane H's re-check
		// ebf043a218): the budget also holds what the product's admission of
		// decision-1 retained - the issuer's first decision in the scope -
		// exactly as scopedAdmissionRecords.admit charges it: the decision
		// record and the standing record, and the reserved room of the
		// decision's withdrawal record (one record and its bytes). 5 records.
		// Admitted in an epoch before the world's block (a fixture choice):
		// the rate fields stay those of no admission in the block's epoch.
		// Before: 2 records, the budget and exempt records' bytes.
		decisionKey := key("decision", qualScopedHash("DECISION", scope, sender, []byte("decision-1")))
		standingKey := key("standing", qualScopedHash("STANDING", scope, sender))
		tombstoneKey := key("withdrawn", qualScopedHash("DECISION", scope, sender, []byte("decision-1")))
		binary.BigEndian.PutUint64(budget, 5)
		binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32+len(scopedAdmissionPrefix+"exempt")+16+
			len(decisionKey)+len(decision)+len(standingKey)+8+len(tombstoneKey)+len(decision)))
		sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
		// Fixture completion (owner decisions 105, 115, 117): the withdrawals'
		// count, which the product's genesis writes beside the budget record at
		// count zero.
		sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
		sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(scope, admissionVersion))
		sp238Put(t, accounts, key("version", admissionVersion), qualRecordFrame(scope, nil, ctx.admission.body))
		sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN"))), qualRecordFrame(scope, independentVersion))
		sp238Put(t, accounts, key("version", independentVersion), qualRecordFrame(scope, nil, ctx.independent.body))
		sp238Put(t, accounts, key("decision", qualScopedHash("DECISION", scope, sender, []byte("decision-1"))), decision)
		// Fixture completion (owner decisions 105, 115): the issuer's standing record, which the product's admission writes with its first decision in the scope.
		sp238Put(t, accounts, key("standing", qualScopedHash("STANDING", scope, sender)), make([]byte, 8))
		if !r.intentCall {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), ctx.intentID...), qualRecordFrame(ctx.intentBody, []byte("OPEN"), nil))
		}
		// The certificates, for the block's time (1000).
		r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
		r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
		r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
		if change != nil {
			change(r, accounts)
		}
		if r.call != nil {
			return r.call(r), r.value, 60000000
		}
		if r.intentCall {
			// The intent call: the canonical body and the bundle of its three proofs.
			if r.bundle == nil {
				a, p, i := r.intentProofs(950, 1040)
				r.bundle = qualRecordFrame(a, p, i)
			}
			return []byte(fmt.Sprintf("DRWARegisterBootstrapIntent@%s@%s", hex.EncodeToString(r.ctx.intentBody), hex.EncodeToString(r.bundle))), r.value, 60000000
		}
		// The call: intent, creation body, certificate frame (owner decision 59).
		frame := r.certificates.frame
		if frame == nil {
			frame = qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent)
		}
		data := fmt.Sprintf("DRWARegisterToken@%s@%s", hex.EncodeToString(ctx.intentID), hex.EncodeToString(r.creation))
		if len(frame) != 0 {
			data += "@" + hex.EncodeToString(frame)
		}
		return []byte(data), r.value, 60000000
	}, r.autoTrie)
	return r
}

// sign puts the digest of the world's creation body into a fixture message
// (field 8 of both forms) and signs it with members 0, 2 and 4 of a roster.
func (r *sp238Registration) sign(message []byte, roster string) []byte {
	fields := qualA38Split(message)
	fields[8] = qualA38Hash(r.creation)
	return qualA38Envelope(qualRecordFrame(fields...), r.keys[roster], 0, 2, 4)
}

func (r *sp238Registration) install() *RegistrationIngress {
	r.t.Helper()
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(r.t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return []byte(r.domain) }, EnableEpoch: r.w.header.Epoch,
		Limits:     RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 8, MaxValidity: 100,
		AdmissionRole: r.ctx.admission.role, IndependentRole: r.ctx.independent.role, Certificates: frame,
		Supports: func([]byte) bool { return r.supported }, IntentGas: r.intentGas})
	require.NoError(r.t, err)
	r.w.candidate.ingress = ingress
	return ingress
}

func (r *sp238Registration) run() (vmcommon.ReturnCode, error) {
	r.t.Helper()
	return r.w.execute(r.w.target(r.t))
}

// The same ordinary registration component, with the factory's current
// plane gate installed but the original owner unavailable, must not create
// a token or consume its existing intent. No fixture stands in for the owner.
func TestQualSP238NativeInitialGateRefusesRegistrationAndIntent(t *testing.T) {
	// Direct ownership is independently checked here; the factory's own
	// broader lifecycle test exercises its integration, not this package's
	// owner coverage. A live ordinary classification cannot be rebound.
	require.ErrorIs(t, (*MetaClassification)(nil).BindNativeMetaInitialPlane(nil), ErrInvalidRegistryRegistration)
	late := qualSP225NewMeta(t, true)
	require.NoError(t, late.owner.BeginExecution())
	require.ErrorIs(t, late.owner.BindNativeMetaInitialPlane(nil), ErrInvalidRegistryRegistration)
	for _, isIntent := range []bool{false, true} {
		name := "registration"
		if isIntent {
			name = "intent"
		}
		t.Run(name, func(t *testing.T) {
			var r *sp238Registration
			if isIntent {
				r = sp238IntentNew(t, 0, nil)
			} else {
				r = sp238RegistrationNew(t, 1000, nil)
			}
			r.install()
			classification, err := NewMetaClassification(ArgsMetaClassification{Accounts: r.w.store,
				PeerAccounts: qualGenesisAccounts(t, false), Coordinator: qualRegistrationCoordinator()})
			require.NoError(t, err)
			require.NoError(t, classification.BindNativeMetaInitialPlane(nil))
			// As MetaClassification.installNext does for the native next
			// candidate, use the original immutable attached lease table.
			r.w.candidate.operations = classification.operations
			code, err := r.run()
			require.NoError(t, err)
			require.Equal(t, vmcommon.UserError, code)
			require.Zero(t, r.count())
			if isIntent {
				require.Empty(t, r.system(append([]byte(registrationIntentPrefix), r.ctx.intentID...)))
			} else {
				require.Equal(t, "OPEN", r.status())
			}
		})
	}
	t.Run("registered lease operation", func(t *testing.T) {
		w := sp238CancellationNew(t, 0, nil, nil)
		w.armCancellation(3000000)
		classification, err := NewMetaClassification(ArgsMetaClassification{Accounts: w.w.store,
			PeerAccounts: qualGenesisAccounts(t, false), Coordinator: qualRegistrationCoordinator()})
		require.NoError(t, err)
		for name, operation := range w.w.candidate.operations.run {
			require.NoError(t, classification.SetLeaseOperation(name, operation))
		}
		require.NoError(t, classification.BindNativeMetaInitialPlane(nil))
		w.w.candidate.operations = classification.operations
		before, size := w.budget()
		code, err := w.run()
		require.NoError(t, err)
		require.Equal(t, vmcommon.UserError, code)
		require.Equal(t, "OPEN", w.status())
		after, afterSize := w.budget()
		require.Equal(t, before, after)
		require.Equal(t, size, afterSize)
	})
}

func TestQualSP238RegistrationFromTheOriginalTransactionToTheToken(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	before := r.count()
	require.Zero(t, before)
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	// The intent is consumed for exactly one token.
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.Equal(t, "CONSUMED", intent.status)
	token := intent.tokenID
	require.True(t, vmcommon.ValidateToken(token), "%q", token)
	// The permanent registry: count and membership, in the same journal.
	require.EqualValues(t, 1, r.count())
	require.NotEmpty(t, r.system([]byte("ELRONDDRWA@registry@member@"+string(token))))
	_, added := r.w.candidate.view.added[string(token)]
	require.True(t, added, "the candidate's view has the member")
	// The association the later rows read: the intent and the manager.
	associated, manager, err := records.registeredToken(token)
	require.NoError(t, err)
	require.Equal(t, r.ctx.intentBody, associated.encoded)
	require.Equal(t, ReservedManagerAddress(), manager)
	// The native token record: the reserved manager owns it, the family is the
	// intent's, nothing is minted and no role exists.
	account, err := r.w.store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	raw, _, err := account.(state.UserAccountHandler).RetrieveValue(token)
	require.NoError(t, err)
	native := &systemSmartContracts.ESDTDataV2{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(native, raw))
	require.Equal(t, ReservedManagerAddress(), native.OwnerAddress)
	require.Equal(t, core.FungibleESDT, string(native.TokenType))
	require.Zero(t, native.MintedValue.Sign())
	require.Empty(t, native.SpecialRoles)
	require.Equal(t, "TokenName", string(native.TokenName))

	// The private preactivation ACK owner reads this exact original's
	// co-committed registration from the native system-account snapshot.
	// This observes stored producer lineage only, not finality or an ACK.
	root, err := r.w.store.Commit()
	require.NoError(t, err)
	finalAccount, err := r.w.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	nativeSystem := finalAccount.(state.UserAccountHandler)
	require.NoError(t, records.verifyRegistrationAckSource(nativeSystem, token, native.TokenType))
	// P19: the immutable registration association and its native activation
	// witness do not have a nonce-local identifier.
	for _, id := range sp235Qualified(token) {
		before, journal := qualSP224State(t, r.w.store)
		before = bytes.Clone(before)
		associated, manager, e := records.registeredToken(id)
		require.ErrorIs(t, e, errInvalidRegistrationRecord)
		require.Nil(t, associated)
		require.Nil(t, manager)
		after, afterJournal := qualSP224State(t, r.w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		require.ErrorIs(t, records.verifyRegistrationAckSource(nativeSystem, id, native.TokenType), errInvalidRegistrationRecord)
		after, afterJournal = qualSP224State(t, r.w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		associated, manager, e = records.registeredToken(token)
		require.NoError(t, e)
		require.Equal(t, intent.encoded, associated.encoded)
		require.Equal(t, ReservedManagerAddress(), manager)
		after, afterJournal = qualSP224State(t, r.w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		require.NoError(t, records.verifyRegistrationAckSource(nativeSystem, token, native.TokenType))
		after, afterJournal = qualSP224State(t, r.w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	}
	// The same valid native registration remains safely unavailable when
	// any independent final-account read fails. No changed stored data or
	// constructed alternative proof: this is the existing storage-fault
	// adapter over the unchanged native account.
	readFailure := fmt.Errorf("native registration source unavailable")
	for read := 1; read <= 5; read++ {
		fault := &sp238FaultStore{failure: readFailure, failRead: read}
		account := &sp238FaultAccount{UserAccountHandler: nativeSystem, store: fault}
		require.ErrorIs(t, records.verifyRegistrationAckSource(account, token, native.TokenType), readFailure)
		require.Equal(t, read, fault.reads)
		require.Zero(t, fault.writes)
	}
	// An ordinary account is not the metachain's native system account.
	require.ErrorIs(t, records.verifyRegistrationAckSource(account.(state.UserAccountHandler), token, native.TokenType), errInvalidRegistrationRecord)
	after, err := r.w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, r.w.store.JournalLen())
}

func (r *sp238Registration) system(key []byte) []byte {
	r.t.Helper()
	account, err := r.w.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(r.t, err)
	value, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(r.t, err)
	return value
}

func (r *sp238Registration) count() uint64 {
	return binary.BigEndian.Uint64(r.system([]byte(registryCountKey)))
}

// status is the stored status of the world's intent.
func (r *sp238Registration) status() string {
	r.t.Helper()
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(r.t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(r.t, err)
	return intent.status
}

func TestQualSP238RegistrationRefusalsThroughTheProcessor(t *testing.T) {
	type world = sp238Registration
	cases := map[string]struct {
		value   int64
		seed    func(r *world, accounts state.AccountsAdapter)
		arrange func(r *world)
		count   uint64
		status  string
		// absent: the world's context names an intent the node does not hold.
		absent bool
	}{
		"the admission certificate is the possession certificate": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.admission = r.certificates.possession
		}, status: "OPEN"},
		"the frame's first two certificates exchanged": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.admission, r.certificates.possession = r.certificates.possession, r.certificates.admission
		}, status: "OPEN"},
		"the frame's last two certificates exchanged": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.possession, r.certificates.independent = r.certificates.independent, r.certificates.possession
		}, status: "OPEN"},
		"the independent approval is signed by the admission roster": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.independent = r.sign(qualA38Message(r.t, r.ctx, 950, 1040), "REGISTER_TOKEN_ADMISSION")
		}, status: "OPEN"},
		"a call without the frame (two arguments)": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = []byte{}
		}, status: "OPEN"},
		"a frame of two certificates": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = qualRecordFrame(r.certificates.admission, r.certificates.possession)
		}, status: "OPEN"},
		"a frame of four fields": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent, r.certificates.independent)
		}, status: "OPEN"},
		"a frame with an empty certificate": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = qualRecordFrame(r.certificates.admission, nil, r.certificates.independent)
		}, status: "OPEN"},
		"a frame with bytes after its last field": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = append(qualRecordFrame(r.certificates.admission, r.certificates.possession, r.certificates.independent), 0)
		}, status: "OPEN"},
		"a frame that is no frame": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.frame = []byte("three certificates")
		}, status: "OPEN"},
		"a frame with a non-minimal length": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			good := qualRecordFrame(r.certificates.admission, r.certificates.possession, []byte{7})
			// the last field's one-byte length written in two bytes
			r.certificates.frame = append(append([]byte{}, good[:len(good)-2]...), 0x81, 0x00, 7)
		}, status: "OPEN"},
		"certificates of another creation body": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			signed := r.creation
			other := qualA38Split(signed)
			other[3] = []byte("OtherName")
			r.creation = qualRecordFrame(other...)
			r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
			r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
			r.certificates.independent = r.sign(qualA38Message(r.t, r.ctx, 950, 1040), "REGISTER_TOKEN")
			r.creation = signed
		}, status: "OPEN"},
		"certificates of another intent": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			id, hash := r.ctx.intentID, r.ctx.intentHash
			r.ctx.intentID, r.ctx.intentHash = qualA38Hash([]byte("another intent")), qualA38Hash([]byte("another body"))
			r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
			r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
			r.certificates.independent = r.sign(qualA38Message(r.t, r.ctx, 950, 1040), "REGISTER_TOKEN")
			r.ctx.intentID, r.ctx.intentHash = id, hash
		}, status: "OPEN"},
		"certificates that expired before the block": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.certificates.independent = r.sign(qualA38Message(r.t, r.ctx, 900, 999), "REGISTER_TOKEN")
		}, status: "OPEN"},
		"the family is not supported at this block": {value: 1000, arrange: func(r *world) { r.supported = false }, status: "OPEN"},
		"the node has no deployment identity open":  {value: 1000, arrange: func(r *world) { r.domain = "" }, status: "OPEN"},
		"the node's domain is another network's":    {value: 1000, arrange: func(r *world) { r.domain = "another-domain" }, status: "OPEN"},
		"one unit less than the issuing fee":        {value: 999, status: "OPEN"},
		"one unit more than the issuing fee":        {value: 1001, status: "OPEN"},
		"the intent is already consumed": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...),
				qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), []byte("OTHER-abcdef")))
		}, status: "CONSUMED"},
		"the intent is cancelled": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("CANCELLED"), nil))
		}, status: "CANCELLED"},
		"the admission decision is withdrawn": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			scope := r.ctx.admission.scope
			id := qualScopedHash("DECISION", scope, r.ctx.issuer, []byte("decision-1"))
			intent := qualA38Split(r.ctx.intentBody)
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...), intent[10])
		}, status: "OPEN"},
		"the genesis committed no reserved manager": {value: 1000, seed: func(_ *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(reservedManagerKey), nil)
		}, status: "OPEN"},
		"the store names another manager": {value: 1000, seed: func(_ *world, accounts state.AccountsAdapter) {
			other := ReservedManagerAddress()
			other[29] = 5
			sp238Put(t, accounts, []byte(reservedManagerKey), other)
		}, status: "OPEN"},
		"no independent head in the state": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", r.ctx.admission.scope, []byte("REGISTER_TOKEN"))...), nil)
		}, status: "OPEN"},
		"the node holds no intent of that identifier": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.ctx.intentID = qualA38Hash([]byte("an intent this node does not hold"))
		}, absent: true},
		// A node whose ingress carries bounds its own record codecs refuse
		// admits nothing: every call is a denial.
		"the node's member bound is below a set's five members": {value: 1000, arrange: func(r *world) { r.w.candidate.ingress.args.MaxMembers = 4 }, status: "OPEN"},
		"the node's record limit is zero":                       {value: 1000, arrange: func(r *world) { r.w.candidate.ingress.args.Limits.Records = 0 }, status: "OPEN"},
		// K.13 P07, the epoch half: before the node's DRWA enforcement epoch
		// no registration is admitted.
		"a block of an epoch before the enforcement epoch": {value: 1000, arrange: func(r *world) {
			r.w.candidate.ingress.args.EnableEpoch = r.w.header.Epoch + 1
		}, status: "OPEN"},
		// K.13 P33: an OPEN intent whose expiry is before the block admits no
		// registration and is not reopened or changed.
		"the intent expired before the block": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) { intent[15] = qualA38U64(999) })
		}, status: "OPEN"},
		// The creation body of the call is not the six-field body.
		"a creation body of five fields": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			r.creation = qualRecordFrame(qualA38Split(r.creation)[:5]...)
		}, status: "OPEN"},
		"a creation body with a short decimals field": {value: 1000, seed: func(r *world, _ state.AccountsAdapter) {
			creation := qualA38Split(r.creation)
			creation[5] = creation[5][:3]
			r.creation = qualRecordFrame(creation...)
		}, status: "OPEN"},
		// The node holds an OPEN intent whose admission decision is not the
		// six-field decision, or whose scope is not the three-field scope: an
		// intent body's fields are opaque to the record codec, so such a
		// record can be held; the registration refuses on reading it.
		"the stored intent's admission decision is no frame": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) { intent[10] = []byte("decision") })
		}, status: "OPEN"},
		"the stored intent's decision names a scope that is no frame": {value: 1000, seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Reintent(t, r, accounts, func(intent [][]byte) {
				decision := qualA38Split(intent[10])
				decision[0] = []byte("scope")
				intent[10] = qualRecordFrame(decision...)
			})
		}, status: "OPEN"},
	}
	for label, c := range cases {
		r := sp238RegistrationNew(t, c.value, c.seed)
		r.install()
		if c.arrange != nil {
			c.arrange(r)
		}
		code, err := r.run()
		assert.NoError(t, err, label)
		assert.Equal(t, vmcommon.UserError, code, label)
		require.EqualValues(t, c.count, r.count(), label)
		if c.absent {
			require.Empty(t, r.stored(), label)
			continue
		}
		require.Equal(t, c.status, r.status(), label)
		require.Empty(t, r.w.candidate.view.added, label)
		_ = err
	}

	// Without the ingress the node refuses before any lease, as before this row.
	r := sp238RegistrationNew(t, 1000, nil)
	code, err := r.run()
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())
	require.Equal(t, "OPEN", r.status())

	// The same original a second time: the intent is consumed, nothing more is created.
	r = sp238RegistrationNew(t, 1000, nil)
	r.install()
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	code, _ = r.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.EqualValues(t, 1, r.count())
	require.Len(t, r.w.candidate.view.added, 1)
}

// sp238Clock names the executing block for the funding and effects owners.
type sp238Clock struct{ r *sp238Registration }

func (c *sp238Clock) IsInterfaceNil() bool { return c == nil }
func (c *sp238Clock) ExecutingBlock() ([]byte, []byte, uint32, error) {
	return []byte("executing block hash of the world....")[:32], []byte("previous block hash of the world....")[:32], c.r.w.header.Epoch, nil
}

// compose installs the carrier funding and the effects owner on the world's
// candidate, as a metachain node has them.
func (r *sp238Registration) compose() (*CarrierFunding, *RegistrationEffectsOwner) {
	r.t.Helper()
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Prices: &sp238Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(r.t, err)
	effects, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &sp238Clock{r}, Funding: funding, Gas: func() uint64 { return 0 }, Shards: 3, Limits: limits,
		RecordBytes: 4096})
	require.NoError(r.t, err)
	require.NoError(r.t, r.w.candidate.writer.SetCarrierFunding(funding))
	require.NoError(r.t, r.w.candidate.writer.SetRegistrationEffects(effects))
	return funding, effects
}

// The registration composed with the rows before it, through the processor:
// the carrier funding (SP2-79) takes the price of the registry delta from the
// registration's gas, the effects owner (SP2-38) withholds the creator's own
// native results, and the processor hands on exactly the registry delta, one
// leg per execution shard with the funded gas.
func TestQualSP238RegistrationFundsAndSendsOnlyTheRegistryDelta(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	funding, effects := r.compose()
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	token := intent.tokenID
	results := r.w.results()
	require.Len(t, results, 3, "one registry delta per execution shard and nothing else")
	seen := map[byte]bool{}
	for _, result := range results {
		require.True(t, bytes.HasPrefix(result.GetData(), []byte(RegistryDeltaFunctionName+"@"+hex.EncodeToString(token)+"@")), "%q", result.GetData())
		require.EqualValues(t, sp279Delta.Success+sp279Delta.Completion, result.GetGasLimit(), "the funded leg")
		require.Zero(t, result.GetValue().Sign())
		receiver := result.GetRcvAddr()
		require.Equal(t, registryDeltaSystemAddress(uint32(receiver[len(receiver)-1])), receiver)
		seen[receiver[len(receiver)-1]] = true
	}
	require.Len(t, seen, 3)
	// The creator's own results are recorded, not sent: the three native
	// messages to each of the three shards.
	ordinal, withheld, err := effects.Withheld(token)
	require.NoError(t, err)
	require.Zero(t, ordinal)
	require.Len(t, withheld, 9)
	acknowledged, err := effects.MemberAcknowledged(token)
	require.NoError(t, err)
	require.False(t, acknowledged, "no shard has answered")
	// The reservation is retained with the member.
	record, err := funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
	require.NoError(t, err)
	require.NotNil(t, record)
}

// The baseline rule the carrier names answer: on a metachain node whose
// built-in container does not know the carrier function, the processor treats
// the registry delta as informative only and hands on nothing.
func TestQualSP238WithoutCarrierNamesTheMetachainDropsTheDelta(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	r.compose()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.EqualValues(t, 1, r.count(), "the registration itself took place")
	require.Empty(t, r.w.results(), "no delta leaves the metachain")

	// The names: exactly the three carrier functions, each refusing execution
	// on the metachain, none replaceable.
	require.Equal(t, []string{RegistryDeltaFunctionName, AdminEffectFunctionName, LifecycleSealFunctionName, BootstrapStateFunctionName,
		SetupPhaseFunctionName, ActivationStateFunctionName, RootNativeReplicaFunctionName}, MetachainCarrierFunctionNames())
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	for _, name := range MetachainCarrierFunctionNames() {
		function, getErr := r.w.builtIns.Get(name)
		require.NoError(t, getErr, name)
		require.True(t, function.IsActive())
		require.False(t, function.IsInterfaceNil())
		function.SetNewGasConfig(nil)
		output, callErr := function.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{})
		require.ErrorIs(t, callErr, ErrCarrierNotExecutableOnMetachain, name)
		require.Nil(t, output, name)
	}
	require.ErrorIs(t, InstallMetachainCarrierNames(r.w.builtIns), ErrCarrierNotExecutableOnMetachain, "a carrier's name is taken once")
	require.ErrorIs(t, InstallMetachainCarrierNames(nil), ErrCarrierNotExecutableOnMetachain)
	require.True(t, (*metachainCarrierName)(nil).IsInterfaceNil())
}

// budget returns the count and the bytes of the retained-record budget.
func (r *sp238Registration) budget() (uint64, uint64) {
	raw := r.system([]byte(scopedAdmissionPrefix + "budget"))
	require.Len(r.t, raw, 32)
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:])
}

// stored returns the world's intent record, or nil.
func (r *sp238Registration) stored() []byte {
	return r.system(append([]byte(registrationIntentPrefix), r.ctx.intentID...))
}

// SP2-38: a bootstrap intent from its signed original transaction to the OPEN
// record, through the real processor and system VM: the issuer's call, the
// admission certificate of the current admission set, the possession proof of
// the intent's proposed Program Administration set and the independent
// certificate of the current independent set, all three read from the bundle
// and verified against this node's state.
func TestQualSP238BootstrapIntentFromTheOriginalTransactionToTheOpenRecord(t *testing.T) {
	r := sp238IntentNew(t, 0, nil)
	r.install()
	require.Empty(t, r.stored())
	count, size := r.budget()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	record := qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil)
	require.Equal(t, record, r.stored(), "the canonical body, OPEN, no token")
	afterCount, afterSize := r.budget()
	require.Equal(t, count+1, afterCount, "one retained record")
	require.Equal(t, size+uint64(len(registrationIntentPrefix)+len(r.ctx.intentID)+len(record)), afterSize)
	require.Zero(t, r.count(), "an intent registers nothing")
	require.Empty(t, r.w.results(), "and sends nothing")

	// The exact intent again: accepted, and nothing more is retained.
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	again, _ := r.budget()
	require.Equal(t, afterCount, again)
	require.Equal(t, record, r.stored())
}

func TestQualSP238BootstrapIntentRefusalsThroughTheProcessor(t *testing.T) {
	type world = sp238Registration
	bundle := func(r *world, order func(a, p, i []byte) [][]byte, window ...uint64) {
		nb, na := uint64(950), uint64(1040)
		if len(window) == 2 {
			nb, na = window[0], window[1]
		}
		a, p, i := r.intentProofs(nb, na)
		r.bundle = qualRecordFrame(order(a, p, i)...)
	}
	cases := map[string]struct {
		value   int64
		seed    func(r *world, accounts state.AccountsAdapter)
		arrange func(r *world)
	}{
		"the node's member bound is below a set's five members": {arrange: func(r *world) { r.w.candidate.ingress.args.MaxMembers = 4 }},
		"a block of an epoch before the enforcement epoch": {arrange: func(r *world) {
			r.w.candidate.ingress.args.EnableEpoch = r.w.header.Epoch + 1
		}},
		// K.13 P01: the intent names its issuer; a sender that is not that
		// issuer retains nothing.
		"an intent that names another issuer than the sender": {seed: func(r *world, _ state.AccountsAdapter) {
			intent := qualA38Split(r.ctx.intentBody)
			intent[1] = bytes.Repeat([]byte{3}, 32)
			r.ctx.intentBody = qualRecordFrame(intent...)
		}},
		// K.13: an intent names exactly one of the two closure plans. Any
		// other plan, no plan, and both plans in one field are refused as the
		// intent's transaction, and nothing is retained.
		"an intent with a closure plan that is neither of the two": {seed: func(r *world, _ state.AccountsAdapter) {
			sp238IntentPlan(r, []byte("retire"))
		}},
		"an intent with the two plans in one field": {seed: func(r *world, _ state.AccountsAdapter) {
			sp238IntentPlan(r, []byte("burn-and-retire,preserve-and-close"))
		}},
		"an intent with a plan in another letter case": {seed: func(r *world, _ state.AccountsAdapter) {
			sp238IntentPlan(r, []byte("Burn-And-Retire"))
		}},
		"an intent with an empty plan": {seed: func(r *world, _ state.AccountsAdapter) {
			sp238IntentPlan(r, nil)
		}},
		// The intent's own admission decision is not the six-field decision,
		// or names a scope that is not the three-field scope.
		"an intent whose admission decision is no frame": {seed: func(r *world, _ state.AccountsAdapter) {
			intent := qualA38Split(r.ctx.intentBody)
			intent[10] = []byte("decision")
			r.ctx.intentBody = qualRecordFrame(intent...)
		}},
		"an intent whose decision names a scope that is no frame": {seed: func(r *world, _ state.AccountsAdapter) {
			intent := qualA38Split(r.ctx.intentBody)
			decision := qualA38Split(intent[10])
			decision[0] = []byte("scope")
			intent[10] = qualRecordFrame(decision...)
			r.ctx.intentBody = qualRecordFrame(intent...)
		}},
		"admission and possession proofs exchanged": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{p, a, i} })
		}},
		"possession and independent proofs exchanged": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{a, i, p} })
		}},
		"two proofs": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, _ []byte) [][]byte { return [][]byte{a, p} })
		}},
		"four proofs": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{a, p, i, i} })
		}},
		"an empty proof": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, _, i []byte) [][]byte { return [][]byte{a, nil, i} })
		}},
		"a bundle that is no frame": {seed: func(r *world, _ state.AccountsAdapter) { r.bundle = []byte("three proofs") }},
		"proofs not yet valid at the block": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{a, p, i} }, 1001, 1090)
		}},
		"proofs expired at the block": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{a, p, i} }, 900, 999)
		}},
		"a window longer than the bound": {seed: func(r *world, _ state.AccountsAdapter) {
			bundle(r, func(a, p, i []byte) [][]byte { return [][]byte{a, p, i} }, 950, 1051)
		}},
		"the independent certificate signed by the admission roster": {seed: func(r *world, _ state.AccountsAdapter) {
			a, p, _ := r.intentProofs(950, 1040)
			r.bundle = qualRecordFrame(a, p, qualA38Envelope(qualA126Message(r.t, r.ctx, 950, 1040), r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4))
		}},
		"the admission decision is withdrawn": {seed: func(r *world, accounts state.AccountsAdapter) {
			id := qualScopedHash("DECISION", r.ctx.admission.scope, r.ctx.issuer, []byte("decision-1"))
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...), qualA38Split(r.ctx.intentBody)[10])
		}},
		"the admission decision is not stored": {seed: func(r *world, accounts state.AccountsAdapter) {
			id := qualScopedHash("DECISION", r.ctx.admission.scope, r.ctx.issuer, []byte("decision-1"))
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), id...), nil)
		}},
		"no independent head in the state": {seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", r.ctx.admission.scope, []byte("REGISTER_TOKEN"))...), nil)
		}},
		"the genesis committed no reserved manager": {seed: func(_ *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(reservedManagerKey), nil)
		}},
		"the intent exists as CANCELLED": {seed: func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("CANCELLED"), nil))
		}},
		"attached value":                         {value: 1},
		"the node has no deployment identity":    {arrange: func(r *world) { r.domain = "" }},
		"the node's domain is another network's": {arrange: func(r *world) { r.domain = "another-domain" }},
		"the node's roles are not the heads'": {arrange: func(r *world) {
			r.w.candidate.ingress.args.AdmissionRole = []byte("another role")
		}},
		"the retention costs more gas than the call has": {arrange: func(r *world) { r.w.candidate.ingress.args.IntentGas = 1 << 40 }},
	}
	for label, c := range cases {
		r := sp238IntentNew(t, c.value, c.seed)
		r.install()
		before := r.stored()
		count, size := r.budget()
		if c.arrange != nil {
			c.arrange(r)
		}
		code, runErr := r.run()
		assert.NoError(t, runErr, label)
		assert.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, before, r.stored(), label)
		afterCount, afterSize := r.budget()
		require.Equal(t, count, afterCount, label)
		require.Equal(t, size, afterSize, label)
	}

	// A node whose ingress has no intent price, and a node without ingress:
	// refused before any lease, as before this row.
	for label, arrange := range map[string]func(r *world){
		"no intent price": func(r *world) { r.intentGas = 0; r.install() },
		"no ingress":      func(*world) {},
	} {
		r := sp238IntentNew(t, 0, nil)
		arrange(r)
		code, err := r.run()
		require.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, r.stored(), label)
	}
}

// sp238Phases is a convergence host fixture: it admits or refuses and records
// what it was asked. The production host and the bootstrap family's owner are
// Lane H's part of this row.
type sp238Phases struct {
	bindings              [][]byte
	admitted              int
	transition, admission error
}

func (h *sp238Phases) IsInterfaceNil() bool { return h == nil }
func (h *sp238Phases) VerifyTransition(binding []byte) error {
	h.bindings = append(h.bindings, bytes.Clone(binding))
	return h.transition
}
func (h *sp238Phases) Admission(binding []byte, _ uint64) error {
	h.admitted++
	return h.admission
}
func (h *sp238Phases) VerifyAck([]byte, []byte, []byte) (uint32, error) { return 0, errConvergence }
func (h *sp238Phases) Complete([]byte, []byte) (*vmcommon.VMOutput, error) {
	return nil, errConvergence
}
func (h *sp238Phases) VerifyParent([]byte, []byte) error { return errConvergence }

// The two read-only services the registration's check asks of its host
// before the lease is issued (DEFECTS items 36/37): this stub retains nothing
// and admits everything.
func (h *sp238Phases) admissionWrites([]byte, uint64) ([]scopedAdmissionWrite, error) {
	return nil, nil
}
func (h *sp238Phases) admitsRetained(...scopedAdmissionWrite) error { return nil }

// sp238UnaskableHost is a convergence host WITHOUT the two read-only
// services: it could charge the budget in the journal and cannot be asked
// before it.
type sp238UnaskableHost struct{ inner *sp238Phases }

func (h *sp238UnaskableHost) IsInterfaceNil() bool { return h == nil }
func (h *sp238UnaskableHost) VerifyTransition(binding []byte) error {
	return h.inner.VerifyTransition(binding)
}
func (h *sp238UnaskableHost) Admission(binding []byte, size uint64) error {
	return h.inner.Admission(binding, size)
}
func (h *sp238UnaskableHost) VerifyAck(a, b, c []byte) (uint32, error) {
	return h.inner.VerifyAck(a, b, c)
}
func (h *sp238UnaskableHost) Complete(a, b []byte) (*vmcommon.VMOutput, error) {
	return h.inner.Complete(a, b)
}
func (h *sp238UnaskableHost) VerifyParent(a, b []byte) error { return h.inner.VerifyParent(a, b) }

// A registration on an ingress whose host cannot be asked what its phase will
// retain is refused by the request's read-only check - an ordinary denial,
// the host never called - and not passed over silently. (No product path
// installs such a host: SetConvergenceHost takes the product's host by type;
// only a test can put another one into the field.) Control: the same stub
// with the two services registers.
func TestQualSP238AHostThatCannotBeAskedRefusesTheRegistration(t *testing.T) {
	control := sp238RegistrationNew(t, 1000, nil)
	asked := &sp238Phases{}
	control.install().convergence = asked
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, asked.admitted)

	r := sp238RegistrationNew(t, 1000, nil)
	inner := &sp238Phases{}
	ingress := r.install()
	ingress.convergence = &sp238UnaskableHost{inner: inner}
	request, requestErr := ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.Nil(t, request)
	require.ErrorIs(t, requestErr, ErrRegistrationIngress)
	require.ErrorIs(t, requestErr, errInvalidRegistrationRecord)
	code, err = r.run()
	require.NoError(t, err, "not the fatal class")
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())
	require.Equal(t, "OPEN", r.status())
	require.Empty(t, inner.bindings, "the host was never called")
	require.Zero(t, inner.admitted)
}

// With the node's convergence host installed, a registration creates the
// bootstrap readiness phase of its token in its own journal, by the one
// definition of that phase; a host that refuses the phase refuses the
// registration; without a host no phase exists.
func TestQualSP238RegistrationCreatesTheBootstrapReadinessPhase(t *testing.T) {
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	phase := func(r *sp238Registration, host convergenceHost) (convergenceTransition, *convergenceRecords) {
		records, err := newRegistrationRecords(r.w.store, marshaller, hasher, 4096)
		require.NoError(t, err)
		bodies, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 8})
		require.NoError(t, err)
		consumed, err := records.intent(r.ctx.intentID)
		require.NoError(t, err)
		transition, err := bootstrapReadinessTransition(records, bodies, consumed.tokenID, consumed, ReservedManagerAddress(), 3)
		require.NoError(t, err)
		phases, err := newConvergenceRecords(r.w.store, r.w.candidate.writer.boundary, marshaller, hasher, 4096, 3, host)
		require.NoError(t, err)
		return transition, phases
	}

	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	host := &sp238Phases{}
	ingress.convergence = host
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Len(t, host.bindings, 1, "the host verified one transition")
	require.Equal(t, 1, host.admitted)
	transition, phases := phase(r, host)
	require.Equal(t, ConvergenceFamilyBootstrap, string(transition.context.family))
	require.Equal(t, r.ctx.intentID, transition.action)
	require.Equal(t, []uint32{0, 1, 2}, transition.shards)
	binding, progress, err := phases.observe(transition)
	require.NoError(t, err, "the phase of the one definition exists")
	require.Equal(t, host.bindings[0], binding, "and it is the one the host verified")
	require.NotNil(t, progress)

	// The host refuses the transition, or its admission: no registration.
	for label, fault := range map[string]func(h *sp238Phases){
		"the host refuses the transition": func(h *sp238Phases) { h.transition = errConvergence },
		"the host refuses the admission":  func(h *sp238Phases) { h.admission = errConvergence },
	} {
		refused := sp238RegistrationNew(t, 1000, nil)
		refusing := &sp238Phases{}
		fault(refusing)
		refused.install().convergence = refusing
		code, _ = refused.run()
		require.NotEqual(t, vmcommon.Ok, code, label)
		require.Zero(t, refused.count(), label)
		require.Equal(t, "OPEN", refused.status(), label)
		require.Empty(t, refused.w.candidate.view.added, label)
	}

	// Without a host: the registration as before, and no phase.
	plain := sp238RegistrationNew(t, 1000, nil)
	plain.install()
	code, err = plain.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	transition, phases = phase(plain, &sp238Phases{})
	_, _, err = phases.observe(transition)
	require.Error(t, err, "no phase was created")

	// Installation: once, and never nothing.
	require.ErrorIs(t, ingress.SetConvergenceHost(nil), ErrRegistrationIngress)
	require.ErrorIs(t, ingress.SetConvergenceHost(&ConvergenceHost{}), ErrRegistrationIngress, "already installed")
	fresh := sp238RegistrationNew(t, 1000, nil).install()
	require.NoError(t, fresh.SetConvergenceHost(&ConvergenceHost{}))
	require.ErrorIs(t, fresh.SetConvergenceHost(&ConvergenceHost{}), ErrRegistrationIngress)
	require.ErrorIs(t, (*RegistrationIngress)(nil).SetConvergenceHost(&ConvergenceHost{}), ErrRegistrationIngress)
}

// sp238Reintent replaces the world's OPEN intent by one whose body differs as
// change says: the body's hash and the intent's identifier are derived again
// (the formulas of the world's seeding), the record is stored OPEN under the
// new identifier and the world's context names it, so the transaction signed
// afterwards names this intent.
func sp238Reintent(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, change func(intent [][]byte)) {
	t.Helper()
	intent := qualA38Split(r.ctx.intentBody)
	change(intent)
	r.ctx.intentBody = qualRecordFrame(intent...)
	r.ctx.intentHash = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), r.ctx.intentBody))
	r.ctx.intentID = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
	sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil))
}

// sp238IntentPlan replaces the closure plan of the world's intent body (the
// fourteenth field of the body) before the transaction is signed.
func sp238IntentPlan(r *sp238Registration, plan []byte) {
	intent := qualA38Split(r.ctx.intentBody)
	intent[13] = plan
	r.ctx.intentBody = qualRecordFrame(intent...)
}
