package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP238Registering is a FACTORY-BUILT metachain node on which a bootstrap
// intent and a registration are sent as signed transactions (SP2-38): Lane
// H's lease world - the node, its owners and its installers as the
// production factory builds and binds them, the real transaction
// preprocessor, the metachain transaction processor and processor version 2
// - with what a registration READS before it.
type qualSP238Registering struct {
	t      *testing.T
	w      *qualSP238HLease
	hash   drwaBuilders.Hash
	domain []byte
	key    crypto.PrivateKey
	issuer []byte
	shard  uint32
	nonce  uint64
	owner  []byte
	sets   [3]drwaBuilders.Set
	// planted names every record the world supplies and the product writer
	// it stands in for.
	planted  []string
	intent   drwaBuilders.Intent
	body     []byte
	digest   []byte
	intentID []byte
	decision []byte
	creation []byte
	// ticker is the created token's ticker; empty means "TOKEN", the value
	// every earlier test used (DEFECTS 76: a measuring world SETS a longer one).
	ticker []byte
	// The last intercepted original is retained by this fixture only so a
	// later node-local receipt-history test can use its actual receipt.
	lastOriginal        *transaction.Transaction
	lastOriginalHash    []byte
	lastOriginalReceipt *nativeValidation.NativeValidationReceipt
}

var qualSP238Programme = []byte("programme")

// The block's time and the window every proof of the world is signed for
// (the node admits a validity of at most 100).
const (
	qualSP238BlockTime = 1234567
	qualSP238NotBefore = 1234540
	qualSP238NotAfter  = 1234620
)

func qualSP238RegisteringNew(t *testing.T, family string) *qualSP238Registering {
	t.Helper()
	return qualSP238RegisteringWith(t, family, true)
}

// qualSP238RegisteringWith is the world with or without the one stored item
// in the ESDT contract's account.
func qualSP238RegisteringWith(t *testing.T, family string, contractStorage bool) *qualSP238Registering {
	t.Helper()
	r, _ := qualSP238RegisteringWithEvaluation(t, family, contractStorage,
		qualSP225GenesisStoreBudget(t, 100, 1<<20, 50), nil)
	return r
}

// qualSP238RegisteringWithEvaluation allows observations at subsequent
// evaluated headers and a test observer on the native registration store.
func qualSP238RegisteringWithEvaluation(t *testing.T, family string, contractStorage bool, db *state.AccountsDB,
	cancellation *sp267CancellationObserver) (*qualSP238Registering, func()) {
	t.Helper()
	r := &qualSP238Registering{t: t}
	var ingress func(*drwa.RegistrationIngress) registrationIngressOperations
	if cancellation != nil {
		ingress = func(actual *drwa.RegistrationIngress) registrationIngressOperations {
			cancellation.RegistrationIngress = actual
			return cancellation
		}
	}
	r.w = qualSP238HLeaseWithIngress(t, db, nil, nil, ingress, func(pcf *processComponentsFactory) {
		pcf.drwaRegistrationIngressInputs.intentGas = 5_000_000
		if cancellation != nil {
			pcf.drwaRegistrationIngressInputs.cancelGas = sp267CancellationGas
		}
	})
	w := r.w
	pcf := w.node.pcf
	// The native token flags are the lease world's: ONE handler, the one the
	// node and its ESDT contract were built with, read by the factory's
	// family support as well. This world sets none beside it.
	// SET: the deployment identity, opened as the identity owner's tests open
	// it (the product opens it in the factory's Create).
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	qualSP238RegisteringOn(t, r, identity.Domain(), family, contractStorage)
	_, err = w.node.user.Commit()
	require.NoError(t, err)
	require.NoError(t, w.node.owner.BeginExecution())

	// SET: the metachain block in execution, opened on the import owner and
	// installed in the hook as the block processor does; an epoch and round
	// in which the node enforces DRWA.
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, end, err := qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)
	return r, end
}

// qualSP238RegisteringOn prepares, on a factory-built metachain that already
// exists (r.w) and whose deployment identity is open with the given domain,
// what a registration by transaction needs: the issuer's key, the three
// authority sets, the PLANTED records (each named in r.planted), and the
// creation body and intent built by the shared builders. It commits nothing
// and begins no block: the caller's world does, before the transactions are
// sent (this file's world above; Lane H's factory-built path for the joined
// test).
func qualSP238RegisteringOn(t *testing.T, r *qualSP238Registering, domain []byte, family string, contractStorage bool) {
	t.Helper()
	w := r.w
	pcf := w.node.pcf
	r.domain = domain
	r.hash = func(raw []byte) []byte { return w.source.Hasher.Compute(string(raw)) }
	limits := pcf.drwaInitialProgrammeStartup.Limits

	r.key, r.issuer = qualSP238Key(t, w)
	r.shard = w.shards.ComputeId(r.issuer)
	require.NotEqual(t, core.MetachainShardId, r.shard)
	r.owner = bytes.Repeat([]byte{0x11}, 32)
	scope := drwaBuilders.Scope(r.domain, r.owner, qualSP238Programme)
	for i, row := range []struct{ id, role string }{{"set-admission", string(limits.AdmissionRole)}, {"set-pa", "Program Administration Authority"},
		{"set-independent", string(limits.IndependentRole)}} {
		members, private := drwaBuilders.Keys(byte(i))
		body := drwaBuilders.SetBody([]byte(row.id), 1, 3, members, []byte(row.role), r.owner, qualSP238Programme)
		r.sets[i] = drwaBuilders.Set{Role: []byte(row.role), Scope: scope, ID: []byte(row.id), Version: drwaBuilders.U64(1), Body: body,
			BodyHash: drwaBuilders.SetHash(r.hash, body), Keys: private}
	}

	account, err := w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(state.UserAccountHandler)
	// Owner decisions 115 and 128 item 1: what is planted here is counted in
	// the retained budget as its product writer would have retained it - one
	// record and its key and value for each, and for the admission decision
	// also the reserved room of its withdrawal record (scopedAdmissionRecords
	// .admit) - done in an epoch before the block, so the rate fields stay.
	// Before: nothing planted here was counted.
	counted, countedBytes := uint64(0), uint64(0)
	put := func(name, writer, key string, value []byte) {
		r.planted = append(r.planted, name+" - stands in for "+writer+"; no product ingress exists")
		require.NoError(t, system.SaveKeyValue([]byte(core.ProtectedKeyPrefix+key), value))
		counted++
		countedBytes += uint64(len(core.ProtectedKeyPrefix+key) + len(value))
	}
	// PLANTED: the two authority heads of the programme's scope, as
	// scopedAdmissionRecords.installInitialPurposePair writes them, and the
	// issuer's admission decision, as scopedAdmissionRecords.admit writes it.
	var admissionVersion []byte
	for _, i := range []int{0, 2} {
		purpose := map[int]string{0: "REGISTER_TOKEN_ADMISSION", 2: "REGISTER_TOKEN"}[i]
		name := map[int]string{0: "the admission set's", 2: "the independent set's"}[i]
		head, headRecord, version, versionRecord := drwaBuilders.PurposeHead(r.hash, r.domain, scope, purpose, nil, r.sets[i].Body)
		put(name+" current pointer", "scopedAdmissionRecords.installInitialPurposePair", "DRWA@scopedAdmission@current@"+string(head), headRecord)
		put(name+" version record", "scopedAdmissionRecords.installInitialPurposePair", "DRWA@scopedAdmission@version@"+string(version), versionRecord)
		if i == 0 {
			admissionVersion = version
		}
	}
	var decisionID []byte
	decisionID, r.decision = drwaBuilders.Decision(r.hash, r.domain, scope, r.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, 5000000)
	put("the issuer's admission decision", "scopedAdmissionRecords.admit", "DRWA@scopedAdmission@decision@"+string(decisionID), r.decision)
	standing, inForce := drwaBuilders.Standing(r.hash, r.domain, scope, r.issuer)
	put("the issuer's standing record", "scopedAdmissionRecords.admit", "DRWA@scopedAdmission@standing@"+string(standing), inForce)
	// The decision's withdrawal record's reserved room (key and the decision's body).
	counted++
	countedBytes += uint64(len(core.ProtectedKeyPrefix+"DRWA@scopedAdmission@withdrawn@"+string(decisionID)) + len(r.decision))
	budgetKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@budget")
	budget, _, err := system.RetrieveValue(budgetKey)
	require.NoError(t, err)
	require.Len(t, budget, 32, "the genesis budget record")
	budget = append([]byte{}, budget...)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+counted)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+countedBytes)
	require.NoError(t, system.SaveKeyValue(budgetKey, budget))
	require.NoError(t, w.node.user.SaveAccount(system))
	// PLANTED: one stored item in the ESDT contract's account. It stands in
	// for the configuration the native genesis writes there (esdt.init saves
	// the contract's configuration; this test node's genesis does not run
	// it). Without any storage the account has no data trie, and a read of a
	// token record in it fails - see the measurement test below.
	if contractStorage {
		contract, loadErr := w.node.user.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, loadErr)
		require.NoError(t, contract.(state.UserAccountHandler).SaveKeyValue([]byte("stand-in for the native genesis's configuration"), []byte{1}))
		require.NoError(t, w.node.user.SaveAccount(contract))
	}

	// BUILT by the shared builders, as a party outside the node prepares
	// them: the creation profile and body, the intent.
	manager := drwa.ReservedManagerAddress()
	flags := [10]byte{1: 1}
	if family != core.FungibleESDT {
		flags[9] = 1
	}
	profile := drwaBuilders.CreationProfile(r.domain, manager, []byte(family), flags)
	name, ticker, decimals := []byte("TokenName"), []byte("TOKEN"), uint32(6)
	if len(r.ticker) != 0 {
		ticker = r.ticker
	}
	r.creation = drwaBuilders.CreationBody([]byte(family), r.hash(profile), name, ticker, decimals)
	r.intent = drwaBuilders.Intent{Network: r.domain, Issuer: r.issuer, Programme: qualSP238Programme, Nonce: []byte("nonce-1"), Family: []byte(family),
		CreationProfile:    r.hash(profile),
		NameCommitment:     r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_NAME/v1"), name)),
		TickerCommitment:   r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_TICKER/v1"), ticker)),
		PropertyCommitment: drwaBuilders.CreationProperties(r.hash, r.hash(profile), decimals), PublicSchema: []byte("public schema profile"),
		Decision: r.decision, SetBodies: [][]byte{r.sets[0].Body, r.sets[1].Body}, SetHashes: [][]byte{r.sets[0].BodyHash, r.sets[1].BodyHash},
		ClosurePlan: []byte("burn-and-retire"), NetworkProfile: []byte("network profile"), Expiry: 5000000}
	r.body = r.intent.Body()
	r.digest = drwaBuilders.IntentDigest(r.hash, r.body)
	r.intentID = drwaBuilders.IntentID(r.hash, r.domain, r.issuer, qualSP238Programme, r.intent.Nonce, r.digest)
}

// qualSP238FixedIssuerSeed, when a test sets it, makes the issuer's key
// deterministic (two worlds compared byte for byte need the same issuer).
// Nil in every other test: a fresh pair, as before.
var qualSP238FixedIssuerSeed []byte

func qualSP238Key(t *testing.T, w *qualSP238HLease) (crypto.PrivateKey, []byte) {
	t.Helper()
	if qualSP238FixedIssuerSeed != nil {
		key, err := w.keyGen.PrivateKeyFromByteArray(qualSP238FixedIssuerSeed)
		require.NoError(t, err)
		address, err := key.GeneratePublic().ToByteArray()
		require.NoError(t, err)
		return key, address
	}
	key, pub := w.keyGen.GeneratePair()
	address, err := pub.ToByteArray()
	require.NoError(t, err)
	return key, address
}

func (r *qualSP238Registering) sign(message []byte, set int) []byte {
	return drwaBuilders.Envelope(r.hash, message, r.sets[set].Keys, 0, 2, 4)
}

// send signs a call with the issuer's next nonce, has the real intercepted
// transaction check it, pools it with its receipt and processes its
// miniblock on the metachain.
func (r *qualSP238Registering) send(value int64, call string) (int, error, []string) {
	w := r.w
	tx, txHash, receipt := w.originalWithValue(r.key, r.issuer, r.nonce, big.NewInt(value), call)
	r.lastOriginal, r.lastOriginalHash, r.lastOriginalReceipt = tx, bytes.Clone(txHash), receipt
	r.nonce++
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(r.t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(r.shard, core.MetachainShardId), receipt)
	last, err := w.process(&block.MiniBlock{SenderShardID: r.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	return last, err, w.outcome()
}

func (r *qualSP238Registering) value(key string) []byte {
	account, err := r.w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(r.t, err)
	item, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + key))
	require.NoError(r.t, err)
	return item
}

// intentCall and registrationCall are the two transactions' data.
func (r *qualSP238Registering) intentCall() string {
	proofs := drwaBuilders.IntentProofs{Network: r.domain, ScopeOwner: r.owner, Programme: qualSP238Programme, Issuer: r.issuer, IntentID: r.intentID,
		IntentDigest: r.digest, Decision: r.decision, SetHashes: r.intent.SetHashes}
	bundle := drwaBuilders.Frame(r.sign(proofs.AdmissionCertificate(r.hash, r.sets[0], qualSP238NotBefore, qualSP238NotAfter), 0),
		r.sign(proofs.Possession(r.hash, r.sets[1], qualSP238NotBefore, qualSP238NotAfter), 1),
		r.sign(proofs.AuthorityCertificate(r.hash, r.sets[2], qualSP238NotBefore, qualSP238NotAfter), 2))
	return vm.DRWABootstrapIntentFunction + "@" + hex.EncodeToString(r.body) + "@" + hex.EncodeToString(bundle)
}

func (r *qualSP238Registering) registrationCall() string {
	registration := drwaBuilders.Registration{Network: r.domain, ScopeOwner: r.owner, Programme: qualSP238Programme, Issuer: r.issuer, IntentID: r.intentID,
		IntentDigest: r.digest, CreationDigest: r.hash(r.creation), Admission: r.sets[0], PA: r.sets[1], Independent: r.sets[2]}
	frame := drwaBuilders.CertificateFrame(
		r.sign(registration.AuthorityCertificate(r.hash, "REGISTER_TOKEN_ADMISSION", qualSP238NotBefore, qualSP238NotAfter), 0),
		r.sign(registration.AuthorityCertificate(r.hash, "PROGRAM_ADMINISTRATION", qualSP238NotBefore, qualSP238NotAfter), 1),
		r.sign(registration.Approval(r.hash, qualSP238NotBefore, qualSP238NotAfter), 2))
	return vm.DRWARegistrationFunction + "@" + hex.EncodeToString(r.intentID) + "@" + hex.EncodeToString(r.creation) + "@" + hex.EncodeToString(frame)
}

// SP2-38: A REGISTRATION TRANSACTION SUCCEEDS ON A FACTORY-BUILT METACHAIN.
//
// The node, its classification owner, its registration ingress, its funding
// owner, effects owner, drivers and convergence host are constructed,
// installed and bound by the production factory (Lane H's lease world); the
// two transactions are signed, checked by the real intercepted transaction,
// pooled with their receipts and processed by the real transaction
// preprocessor, the metachain transaction processor and processor version 2.
//
// The bootstrap intent is sent as a TRANSACTION (DRWARegisterBootstrapIntent)
// and stored OPEN by the product; the registration (DRWARegisterToken, with
// the native issuing cost as its value) consumes it, creates the token under
// the reserved manager and registers the member; the test asserts the native
// creator's results the effects owner withholds (three per execution shard).
// It does NOT show the registry delta forwarded to the shards: on this
// factory lease world the built-in container is empty and no result is
// forwarded (DEFECTS 66, measured by Lane H). (Before: "and hands on the
// registry delta to each of the three execution shards", backed by no
// assertion.)
//
// PLANTED, and nothing else: the three records a registration READS for
// which no product ingress exists - the admission set's and the independent
// set's heads and the issuer's admission decision (each labelled with the
// writer it stands in for) - and one stored item in the ESDT contract's
// account for the native genesis's configuration. SET: the inputs no product
// code sets (prices, the intent's price, limits' bounds and role names -
// the lease world's), the native token flags, the deployment identity and
// the block in execution.
func TestQualSP238ARegistrationTransactionSucceedsOnAFactoryBuiltMetachain(t *testing.T) {
	r, meter, _ := sp267World(t, nil)
	require.Len(t, r.planted, 6, "two heads of two records each, the decision and its issuer's standing record")
	for _, name := range r.planted {
		t.Logf("SP2-38_FACTORY_REGISTRATION planted: %s", name)
	}
	require.True(t, r.w.owners.DRWAConvergenceHost().HasFamilyOwner(drwa.ConvergenceFamilyBootstrap), "the factory installed the host with the bootstrap family's owner")
	intentKey := "DRWA@registration@intent@" + string(r.intentID)
	require.Empty(t, r.value(intentKey), "no intent before its transaction")

	sp267Open(t, r, meter, "CONSUMED")
	const budgetKey = "DRWA@scopedAdmission@budget"
	openBudget := bytes.Clone(r.value(budgetKey))
	openLeaves := sp267CommitLeaves(t, r)
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	registration := r.registrationCall()
	seen := sp267Call(t, r, meter, "CONSUMED", "register", 1000, registration, vmcommon.Ok)
	token := ""
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "the registration is accepted: %q", line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			token = strings.Split(line, "|")[1]
		}
	}
	require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token, "the native creator created the token: %q", seen)
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"), "one member")
	require.Equal(t, []byte(token), r.value("DRWA@registry@entry@"+string(drwaBuilders.U64(0))))
	require.Equal(t, []byte{1}, r.value("DRWA@registry@member@"+token))
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), []byte(token)), r.value(intentKey), "the intent is consumed for that token")
	require.Equal(t, drwaBuilders.Frame([]byte(token), r.intentID, r.digest, r.body, drwa.ReservedManagerAddress()), r.value("DRWA@registration@token@"+token),
		"the token's association names the reserved manager")
	require.Equal(t, drwaBuilders.Frame([]byte(token), r.intentID, []byte("BootstrapDeny")), r.value("DRWA@registration@activation@"+token))
	// TX-SP2-23-1-1: the installed bootstrap owner must bind the phase to
	// the actual consumed intent in the same registration operation. Form
	// expected bytes from the independent registration inputs, not a read
	// of the phase that is being checked.
	frame := drwaBuilders.Frame
	manager := drwa.ReservedManagerAddress()
	lineage := frame(r.domain, []byte(token), r.intentID, r.digest, []byte("CONSUMED"))
	identity := frame([]byte("BOOTSTRAP_READINESS"), r.intentID, []byte("TYPE_PROFILE_READINESS"), lineage)
	phaseKey := "DRWA@convergence@" + string(identity)
	receiptKey := "DRWA@convergenceReceipt@" + string(r.hash(identity))
	activation := frame([]byte(token), r.intentID, []byte("BootstrapDeny"))
	target := r.hash(frame(activation, r.intent.Family, r.intent.CreationProfile, manager, []byte{1}))
	authorities := drwaBuilders.DependencyCommitment(r.hash,
		drwaBuilders.Reference{Kind: append([]byte("authority:"), r.sets[0].Role...), ID: r.sets[0].ID, Version: r.sets[0].Version, Hash: r.sets[0].BodyHash},
		drwaBuilders.Reference{Kind: append([]byte("authority:"), r.sets[1].Role...), ID: r.sets[1].ID, Version: r.sets[1].Version, Hash: r.sets[1].BodyHash})
	dependencies := r.hash(frame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, r.intent.CreationProfile, r.intent.PublicSchema, r.intent.NetworkProfile))
	shards := frame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	predecessor := r.hash(frame([]byte(token), r.intentID, r.digest, r.body, manager))
	bindingFields := [][]byte{[]byte("BOOTSTRAP_READINESS"), r.intentID, r.digest, []byte("TYPE_PROFILE_READINESS"), []byte(token),
		drwaBuilders.U64(1), target, dependencies, r.hash(shards), shards, lineage, predecessor}
	binding := frame(bindingFields...)
	bitmap, acks := []byte{0}, frame(nil, nil, nil)
	phase := frame(binding, []byte("PENDING"), bitmap, acks, r.hash(frame(binding, bitmap, acks)))
	receipt := r.hash(binding)
	require.Equal(t, phase, r.value(phaseKey))
	require.Equal(t, receipt, r.value(receiptKey))

	// Read-only verification by the installed native family owner. The
	// exact valid binding is the control; one changed observation must
	// refuse without touching the account root or journal.
	store := r.w.node.user
	root, err := store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := store.JournalLen()
	host := r.w.owners.DRWAConvergenceHost()
	verify := func(raw []byte, want error) {
		t.Helper()
		if want == nil {
			require.NoError(t, host.VerifyTransition(raw))
		} else {
			require.ErrorIs(t, host.VerifyTransition(raw), want)
		}
		got, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, got)
		require.Equal(t, journal, store.JournalLen())
		require.Equal(t, phase, r.value(phaseKey))
		require.Equal(t, receipt, r.value(receiptKey))
	}
	verify(binding, nil)
	changed := append([][]byte(nil), bindingFields...)
	changed[11] = r.hash([]byte("unrelated predecessor observation"))
	verify(frame(changed...), drwa.ErrBootstrapReadiness)
	verify(binding, nil)
	require.Len(t, seen, 8)
	t.Logf("SP2-38_FACTORY_REGISTRATION token %s; outcome %d lines", token, len(seen))

	// The native creator's results to the shards, withheld by the effects
	// owner. Measured: THREE per execution shard - the global burn role set
	// by the native creator, the token's type, and the DRWA creator's
	// removal of the global burn role - with the dynamic-token flag and the
	// global-burn-role flag on in the contract's own handler. (With only the
	// dynamic flag: one per shard, the type. This test's first form,
	// 4c880918df, ran with both off in the contract.)
	ordinal, withheld, err := r.w.owners.DRWARegistrationEffects().Withheld([]byte(token))
	require.NoError(t, err)
	names := map[string]int{}
	for _, effect := range withheld {
		names[strings.Split(string(effect.Transfer.Data), "@")[0]]++
	}
	require.Len(t, withheld, 9)
	t.Logf("SP2-38_FACTORY_REGISTRATION withheld results: %d, by name %v", len(withheld), names)
	require.Equal(t, map[string]int{"ESDTSetBurnRoleForAll": 3, "ESDTSetTokenType": 3, "ESDTUnSetBurnRoleForAll": 3}, names)

	// Reconstruct each charged entry independently of the retained counter.
	// The progress slot reserves the COMPLETE encoding even while PENDING.
	require.Zero(t, ordinal)
	tokenBytes := []byte(token)
	consumed := frame(r.body, []byte("CONSUMED"), tokenBytes)
	open := frame(r.body, []byte("OPEN"), nil)
	association := frame(tokenBytes, r.intentID, r.digest, r.body, manager)
	withheldFields := [][]byte{drwaBuilders.U64(0)}
	for _, effect := range withheld {
		transfer := effect.Transfer
		withheldFields = append(withheldFields, frame(effect.Destination, drwaBuilders.U32(transfer.Index),
			transfer.Data, transfer.AsyncData, []byte{byte(transfer.CallType)}, transfer.SenderAddress))
	}

	class := drwa.RegistryDeltaCarrierClass
	deltaID := append(bytes.Clone(tokenBytes), drwaBuilders.U64(0)...)
	funding, err := r.w.owners.DRWACarrierFunding().Read(class, deltaID)
	require.NoError(t, err)
	require.NotNil(t, funding)
	require.Equal(t, uint32(3), funding.Legs)
	require.Equal(t, drwa.CarrierOpen, funding.Phase)
	require.Equal(t, make([]byte, 32), funding.Outcomes)
	require.Zero(t, funding.Redrives)
	const fundingTag = "DRWA/CARRIER_FUNDING/candidate1"
	fundingIdentity := r.hash(frame([]byte(fundingTag), []byte(class), deltaID))
	var priceBytes []byte
	for _, price := range []uint64{funding.Price.Source, funding.Price.Destination, funding.Price.Success,
		funding.Price.Refund, funding.Price.Completion} {
		priceBytes = binary.BigEndian.AppendUint64(priceBytes, price)
	}
	fundingRecord := frame([]byte(fundingTag), fundingIdentity, funding.Identity, priceBytes,
		drwaBuilders.U32(3), []byte{drwa.CarrierOpen}, make([]byte, 32), drwaBuilders.U64(0))

	hashBytes := make([]byte, len(receipt))
	completeBitmap := []byte{7}
	completeAcks := frame(hashBytes, hashBytes, hashBytes)
	reservedProgress := frame(binding, []byte("COMPLETE"), completeBitmap, completeAcks, hashBytes)
	charged := []struct {
		key                  string
		stored, reserved     []byte
		wantKeyBytes         int
		wantStoredBytes      int
		wantReservationBytes int
	}{
		{key: "DRWA@registration@activation@" + token, stored: activation, wantKeyBytes: 47, wantStoredBytes: 63},
		{key: "DRWA@registration@token@" + token, stored: association, wantKeyBytes: 42, wantStoredBytes: 1_391},
		{key: "DRWA@carrierFunding@" + string(fundingIdentity), stored: fundingRecord, wantKeyBytes: 58, wantStoredBytes: 196},
		{key: "DRWA@registrationEffects@" + string(frame(tokenBytes)), stored: frame(withheldFields...), wantKeyBytes: 45, wantStoredBytes: 949},
		{key: "DRWA@adminHistory@head@" + token, stored: make([]byte, 8+len(hashBytes)), wantKeyBytes: 41, wantStoredBytes: 40},
		{key: receiptKey, stored: receipt, wantKeyBytes: 62, wantStoredBytes: 32},
		{key: phaseKey, stored: phase, reserved: reservedProgress, wantKeyBytes: 230, wantStoredBytes: 478, wantReservationBytes: 97},
	}
	replacementGrowth := len(consumed) - len(open)
	require.Positive(t, replacementGrowth)
	require.Equal(t, 16, replacementGrowth)
	additionalBytes := uint64(replacementGrowth)
	for _, record := range charged {
		require.Equal(t, record.stored, r.value(record.key))
		storedBytes := len(record.stored)
		valueBytes := storedBytes
		if record.reserved != nil {
			valueBytes = len(record.reserved)
		}
		keyBytes := len(core.ProtectedKeyPrefix) + len(record.key)
		class := strings.Split(record.key, "@")[1]
		require.Equal(t, record.wantKeyBytes, keyBytes, "%s key bytes", class)
		require.Equal(t, record.wantStoredBytes, storedBytes, "%s stored value bytes", class)
		require.Equal(t, record.wantReservationBytes, valueBytes-storedBytes, "%s value reservation bytes", class)
		additionalBytes += uint64(keyBytes + valueBytes)
		t.Logf("SP267_CONSUMED class=%q stored_value_bytes=%d charged_value_bytes=%d key_bytes=%d",
			class, storedBytes, valueBytes, keyBytes)
	}
	additionalRecords := uint64(len(charged))
	wantBudget := bytes.Clone(openBudget)
	binary.BigEndian.PutUint64(wantBudget, binary.BigEndian.Uint64(openBudget)+additionalRecords)
	binary.BigEndian.PutUint64(wantBudget[8:], binary.BigEndian.Uint64(openBudget[8:])+additionalBytes)
	binary.BigEndian.PutUint64(wantBudget[24:], binary.BigEndian.Uint64(openBudget[24:])+additionalRecords)
	require.Equal(t, wantBudget, r.value(budgetKey))

	require.Equal(t, uint64(3787), additionalBytes)
	require.Equal(t, uint64(7), additionalRecords)
	registeredLeaves := sp267CommitLeaves(t, r)
	sp267AssertLeaves(t, "CONSUMED", "register", openLeaves, registeredLeaves, 11, 3_995)
	// Replay the identical payload at the same evaluated header.
	sp267Refuse(t, r, meter, "CONSUMED", "repeat", 1000, registration, "DRWA registration refused")
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"), "still one member")
	require.Equal(t, phase, r.value(phaseKey), "replay did not change the original readiness record")
	require.Equal(t, receipt, r.value(receiptKey), "replay did not change the creation receipt")
	require.Equal(t, wantBudget, r.value(budgetKey), "replay did not charge the retained workset again")
	committedRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, registeredLeaves, r17SP267RegistrationLeaves(t, store))
	require.Zero(t, store.JournalLen())
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committedRoot)))
	require.Equal(t, consumed, r.value(intentKey))
	require.Equal(t, wantBudget, r.value(budgetKey))
	for _, record := range charged {
		require.Equal(t, record.stored, r.value(record.key))
	}
	readbackRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, committedRoot, readbackRoot)
	require.Zero(t, store.JournalLen())
	t.Logf("SP267_CONSUMED replaced_value_growth=%d additional_records=%d additional_charged_bytes=%d additional_epoch_rate=%d",
		replacementGrowth, additionalRecords, additionalBytes, additionalRecords)
}

// MEASURED on the same world, pinned as it is: on a node whose ESDT
// contract account holds NO storage at all, the same well-formed
// registration ends in vm.ErrDRWAExecution ("trie is nil") - a read of the
// contract's account inside the registration meets an account without a data
// trie. By reading, a product genesis does not leave that state: the native
// contract's init stores its configuration in that account
// (vm/systemSmartContracts/esdt.go, init). This test node's genesis does not
// run it, so the world plants one item; this test builds the world without that
// plant to show what the plant stands in for. NOT shown: a factory-built genesis with the
// native contract initialized.
func TestQualSP238MEASUREMENTARegistrationOnANodeWhoseTokenContractHasNoStorageIsFatal(t *testing.T) {
	r := qualSP238RegisteringWith(t, core.FungibleESDT, false)
	last, err, _ := r.send(0, r.intentCall())
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value("DRWA@registration@intent@"+string(r.intentID)), "the intent does not need the contract's storage")
	last, err, _ = r.send(1000, r.registrationCall())
	t.Logf("SP2-38_FACTORY_REGISTRATION without storage in the contract's account: last %d, error %v", last, err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "MEASUREMENT: the fatal class")
	require.ErrorContains(t, err, "trie is nil")
	require.Equal(t, -1, last)
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
}
