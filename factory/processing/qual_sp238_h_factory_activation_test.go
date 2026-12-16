package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP238HActivation is the factory-built world at the point where the
// issuer's activation can be sent: the registration path run, the programme
// authority sets installed by the product's driver, the original's parts
// built.
type qualSP238HActivation struct {
	t             *testing.T
	reached       *qualSP238HReached
	key           crypto.PrivateKey
	issuer        []byte
	shard         uint32
	nonce         uint64
	token         []byte
	hash          drwaBuilders.Hash
	sets          [3]drwaBuilders.Set
	ceb           drwaBuilders.CEB
	genesis       []byte
	certificates  []byte
	carriers      []*smartContractResult.SmartContractResult
	maximal       bool
	materialCount int
	proofSigners  []int
	materialData  map[string][]byte
	// planted are the keys of the records the world supplies for the
	// activation, by name, in the order planted.
	names   []string
	planted map[string][]byte
	// standingKey is the key of the issuer's standing record of the scope,
	// planted with the decision (not among the named prerequisites yet).
	standingKey []byte
}

func (a *qualSP238HActivation) value(store state.AccountsAdapter, key []byte) []byte {
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(a.t, err)
	item, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(a.t, err)
	return item
}

// send signs the activation with the issuer's next nonce, has the real
// intercepted transaction check it, pools it with its receipt and processes
// its miniblock on the metachain.
func (a *qualSP238HActivation) send() (int, error, []string) {
	w := a.reached.lease
	call := vm.DRWAActivationFunction + "@" + hex.EncodeToString(a.token) + "@" + hex.EncodeToString(a.genesis) + "@" + hex.EncodeToString(a.certificates) + "@" + hex.EncodeToString(drwaBuilders.Frame(a.materials()...))
	tx, txHash, receipt := w.original(a.key, a.issuer, a.nonce, call)
	a.nonce++
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(a.t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(a.shard, core.MetachainShardId), receipt)
	last, err := w.process(&block.MiniBlock{SenderShardID: a.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	a.carriers = nil
	for _, result := range w.results {
		if scr, ok := result.(*smartContractResult.SmartContractResult); ok && bytes.HasPrefix(scr.Data, []byte(drwa.ActivationStateFunctionName+"@")) {
			a.carriers = append(a.carriers, scr)
		}
	}
	return last, err, w.outcome()
}

func (a *qualSP238HActivation) materials() [][]byte {
	material := func(name string) []byte { return []byte("synthetic material of " + name) }
	if a.materialData != nil {
		material = func(name string) []byte { return a.materialData[name] }
	}
	materials := [][]byte{material("manifest")}
	others := append([]drwaBuilders.Reference(nil), a.ceb.Dependencies...)
	frame := drwaBuilders.Frame
	sort.Slice(others, func(i, j int) bool {
		return bytes.Compare(frame(others[i].Kind, others[i].ID, others[i].Version), frame(others[j].Kind, others[j].ID, others[j].Version)) < 0
	})
	for _, other := range others {
		materials = append(materials, material(string(other.Kind)))
	}
	return materials
}

func qualSP238HActivationNew(t *testing.T, families ...string) *qualSP238HActivation {
	return qualSP238HActivationOn(t, nil, nil, false, families...)
}

// The optional metered store and maximal input are reserved for the labelled
// synthetic economic probe; existing fixture callers retain their inputs.
func qualSP238HActivationOn(t *testing.T, store *state.AccountsDB, hashes *x70BAHashMeter, maximal bool, families ...string) *qualSP238HActivation {
	count, signers := 0, []int(nil)
	if maximal {
		count, signers = 46, []int{0, 1, 2, 3, 4}
	}
	return qualSP238HActivationShape(t, store, hashes, count, signers, families...)
}

func qualSP238HActivationShape(t *testing.T, store *state.AccountsDB, hashes *x70BAHashMeter, count int, signers []int, families ...string) *qualSP238HActivation {
	t.Helper()
	tokenFamily := qualSP238HFamilyOf(families)
	a := &qualSP238HActivation{t: t, planted: map[string][]byte{}, maximal: count != 0, materialCount: count, proofSigners: signers}
	note := func(name string, key []byte) {
		a.names = append(a.names, name)
		a.planted[name] = key
	}
	keyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	key, pub := keyGen.GeneratePair()
	issuer, err := pub.ToByteArray()
	require.NoError(t, err)
	a.key, a.issuer = key, issuer

	owner, programme := make([]byte, 32), []byte("programme")
	for i := range owner {
		owner[i] = 0x11
	}
	var sets [3]drwaBuilders.Set
	var scope, decision, admissionVersion []byte
	var hash drwaBuilders.Hash
	var intent drwaBuilders.Intent
	reached := qualSP238HPathWithStore(t, store, hashes, func(t *testing.T, store *state.AccountsDB, _ marshal.Marshalizer, h func([]byte) []byte, domain, token []byte) *qualSP238HRegistered {
		hash = h
		scope = drwaBuilders.Scope(domain, owner, programme)
		for i, row := range []struct{ id, role string }{{"set-admission", "admission role of the test"},
			{"set-pa", "Program Administration Authority"}, {"set-independent", "independent role of the test"}} {
			members, private := drwaBuilders.Keys(byte(i))
			body := drwaBuilders.SetBody([]byte(row.id), 1, 3, members, []byte(row.role), owner, programme)
			sets[i] = drwaBuilders.Set{Role: []byte(row.role), Scope: scope, ID: []byte(row.id), Version: drwaBuilders.U64(1), Body: body,
				BodyHash: drwaBuilders.SetHash(hash, body), Keys: private}
		}
		system := func() state.UserAccountHandler {
			account, loadErr := store.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, loadErr)
			return account.(state.UserAccountHandler)
		}
		account := system()
		put := func(name, key string, value []byte) {
			note(name, []byte(core.ProtectedKeyPrefix+key))
			require.NoError(t, account.SaveKeyValue([]byte(core.ProtectedKeyPrefix+key), value))
		}
		for _, i := range []int{0, 2} {
			purpose := map[int]string{0: "REGISTER_TOKEN_ADMISSION", 2: "REGISTER_TOKEN"}[i]
			name := map[int]string{0: "the admission", 2: "the independent"}[i]
			head, headRecord, version, versionRecord := drwaBuilders.PurposeHead(hash, domain, scope, purpose, nil, sets[i].Body)
			put(name+" head", "DRWA@scopedAdmission@current@"+string(head), headRecord)
			put(name+" head's version record", "DRWA@scopedAdmission@version@"+string(version), versionRecord)
			if i == 0 {
				admissionVersion = version
			}
		}
		var decisionID []byte
		decisionID, decision = drwaBuilders.Decision(hash, domain, scope, issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, 5000000)
		put("the issuer's admission decision", "DRWA@scopedAdmission@decision@"+string(decisionID), decision)
		// PLANTED with the decision (fixture completion, owner decision 115):
		// the issuer's standing record of the scope, which the product writes
		// when it admits a decision - eight zero bytes while the issuer is in
		// force. Its identity is the scoped digest "STANDING" of the scope and
		// the issuer: the decision identity's construction without the
		// version (Lane E's form for the correction of DEFECTS 41 and 46).
		// NOT YET in the list of named prerequisites: no product code of
		// this tree reads it, so the prerequisites test could not require it;
		// it joins that list, as required, with the correction that reads it.
		a.standingKey = []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@standing@" + string(drwaBuilders.ScopedHash(hash, domain, "STANDING", scope, issuer)))
		require.NoError(t, account.SaveKeyValue(a.standingKey, make([]byte, 8)))

		family, profile, schema, network := []byte(tokenFamily), []byte("creation profile"), []byte("public schema profile"), []byte("network profile")
		intent = drwaBuilders.Intent{Network: domain, Issuer: issuer, Programme: programme, Nonce: []byte("nonce-1"), Family: family, CreationProfile: profile,
			NameCommitment: hash([]byte("name")), TickerCommitment: hash([]byte("ticker")), PropertyCommitment: hash([]byte("property")), PublicSchema: schema,
			Decision: decision, SetBodies: [][]byte{sets[0].Body, sets[1].Body}, SetHashes: [][]byte{sets[0].BodyHash, sets[1].BodyHash},
			ClosurePlan: []byte("burn-and-retire"), NetworkProfile: network, Expiry: 5000000}
		r := &qualSP238HRegistered{body: intent.Body()}
		r.digest = drwaBuilders.IntentDigest(hash, r.body)
		r.intentID = drwaBuilders.IntentID(hash, domain, issuer, programme, intent.Nonce, r.digest)
		manager := drwa.ReservedManagerAddress()
		frame := drwaBuilders.Frame
		activation := frame(token, r.intentID, []byte("BootstrapDeny"))
		target := hash(frame(activation, family, profile, manager, []byte{1}))
		authorities := drwaBuilders.DependencyCommitment(hash,
			drwaBuilders.Reference{Kind: append([]byte("authority:"), sets[0].Role...), ID: sets[0].ID, Version: sets[0].Version, Hash: sets[0].BodyHash},
			drwaBuilders.Reference{Kind: append([]byte("authority:"), sets[1].Role...), ID: sets[1].ID, Version: sets[1].Version, Hash: sets[1].BodyHash})
		dependencies := hash(frame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, profile, schema, network))
		lineage := frame(domain, token, r.intentID, r.digest, []byte("CONSUMED"))
		predecessor := hash(frame(token, r.intentID, r.digest, r.body, manager))
		ids := frame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
		r.binding = frame([]byte("BOOTSTRAP_READINESS"), r.intentID, r.digest, []byte("TYPE_PROFILE_READINESS"), token, drwaBuilders.U64(1), target, dependencies,
			hash(ids), ids, lineage, predecessor)
		r.phaseKey = append([]byte(core.ProtectedKeyPrefix+"DRWA@convergence@"),
			frame([]byte("BOOTSTRAP_READINESS"), r.intentID, []byte("TYPE_PROFILE_READINESS"), lineage)...)
		bitmap, acks := []byte{0}, frame(nil, nil, nil)
		put("the consumed intent", "DRWA@registration@intent@"+string(r.intentID), frame(r.body, []byte("CONSUMED"), token))
		put("the token's association", "DRWA@registration@token@"+string(token), frame(token, r.intentID, r.digest, r.body, manager))
		put("the Activation record (BootstrapDeny)", "DRWA@registration@activation@"+string(token), activation)
		// PLANTED: the token's registry records as RegisterToken leaves them
		// in one journal (process/drwa/registryRegistration.go L254-281): the
		// member, the ordinal entry and the count. The activation reads the
		// member only (see the prerequisites test).
		put("the registry count", "DRWA@registry@count", drwaBuilders.U64(1))
		put("the registry entry", "DRWA@registry@entry@"+string(drwaBuilders.U64(0)), token)
		put("the registry member", "DRWA@registry@member@"+string(token), []byte{1})
		note("the readiness phase record", r.phaseKey)
		require.NoError(t, account.SaveKeyValue(r.phaseKey, frame(r.binding, []byte("PENDING"), bitmap, acks, hash(frame(r.binding, bitmap, acks)))))
		require.NoError(t, store.SaveAccount(account))
		return r
	}, nil, tokenFamily)
	return a.over(reached, qualSP238HActivationMaterial{sets: sets, scope: scope, programme: intent.Programme, closurePlan: intent.ClosurePlan, hash: hash}, tokenFamily)
}

// qualSP238HActivationMaterial is what the activation's original is built
// from beside the reached world: the registration's three authority sets
// with their keys (0 the admission set, 1 the Program Administration set,
// 2 the independent set), the programme scope, the consumed intent's closure
// plan and the node's hash.
type qualSP238HActivationMaterial struct {
	sets        [3]drwaBuilders.Set
	scope       []byte
	programme   []byte
	closurePlan []byte
	hash        drwaBuilders.Hash
}

// qualSP238HActivationOver brings a world reached by ANY registration - the
// planting one or one made by the product's transactions
// (qualSP238HPathByTransaction) - to the point where the issuer's activation
// can be sent: it installs the token's two programme authority sets by the
// product's driver and builds the original's parts. key and issuer are the
// registration's issuer; nonce is the issuer's next nonce.
func qualSP238HActivationOver(t *testing.T, reached *qualSP238HReached, key crypto.PrivateKey, issuer []byte, nonce uint64,
	m qualSP238HActivationMaterial, families ...string) *qualSP238HActivation {
	t.Helper()
	a := &qualSP238HActivation{t: t, planted: map[string][]byte{}, key: key, issuer: issuer, nonce: nonce}
	return a.over(reached, m, qualSP238HFamilyOf(families))
}

func (a *qualSP238HActivation) over(reached *qualSP238HReached, m qualSP238HActivationMaterial, tokenFamily string) *qualSP238HActivation {
	t, issuer := a.t, a.issuer
	note := func(name string, key []byte) {
		a.names = append(a.names, name)
		a.planted[name] = key
	}
	sets, scope, hash := m.sets, m.scope, m.hash
	w, token := reached.lease, []byte(reached.token)

	material := func(name string) []byte { return []byte("synthetic material of " + name) }
	ceb := drwaBuilders.CEB{Epoch: 1, Programme: bytes.Clone(m.programme), Token: token, TokenType: 2, SupplyOrigin: qualSP238HSupplyOrigin, SupplyOriginShard: 1,
		SupplyAuthoritySetID: []byte("supply-set"), TerminalBurn: true, ExpectedTokenAdminStateHash: hash([]byte("admin state")),
		ClosurePlan: m.closurePlan, TerminalSemanticsHash: hash([]byte("terminal")),
		Manifest: drwaBuilders.Reference{ID: []byte("drwa-manifest"), Version: []byte{3}, Hash: hash(material("manifest"))},
		Authorities: []drwaBuilders.Reference{{Kind: sets[0].Role, ID: sets[0].ID, Version: sets[0].Version, Hash: sets[0].BodyHash},
			{Kind: sets[1].Role, ID: sets[1].ID, Version: sets[1].Version, Hash: sets[1].BodyHash}},
		Dependencies: []drwaBuilders.Reference{{Kind: []byte("gas-schedule"), ID: []byte("network"), Version: []byte{9}, Hash: hash(material("gas-schedule"))},
			{Kind: []byte("schema"), ID: []byte("public"), Version: []byte{2}, Hash: hash(material("schema"))}}}
	if a.maximal {
		// The factory's activation writer also frames CEB and certificates
		// together within RecordBytes. Five signatures per certificate reduce
		// the simultaneously reachable reference count.
		const total = 4294
		count := a.materialCount
		a.materialData = make(map[string][]byte, count)
		makeMaterial := func(i int) []byte {
			extra := total - count
			long := min(count, extra/127)
			n := 1
			if i < long {
				n += 127
			}
			remainder := extra - long*127
			for j := 0; j <= i; j++ {
				initial := 1
				if j < long {
					initial += 127
				}
				add := min(remainder, 4096-initial)
				if j == i {
					n += add
				}
				remainder -= add
			}
			out := bytes.Repeat([]byte{0x5a}, n)
			out[0] = byte(i)
			return out
		}
		manifest := makeMaterial(0)
		a.materialData["manifest"] = manifest
		ceb.Manifest = drwaBuilders.Reference{ID: []byte{1}, Version: []byte{1}, Hash: hash(manifest)}
		ceb.Dependencies = nil
		for i := 1; i < count; i++ {
			kind := []byte{byte(i)}
			body := makeMaterial(i)
			a.materialData[string(kind)] = body
			ceb.Dependencies = append(ceb.Dependencies, drwaBuilders.Reference{Kind: kind, ID: []byte{1}, Version: []byte{1}, Hash: hash(body)})
		}
		require.LessOrEqual(t, len(ceb.Body(hash)), 3128)
	}
	family, err := core.ConvertESDTTypeToUint32(tokenFamily)
	require.NoError(t, err)
	ceb.TokenType = family
	if tokenFamily == core.FungibleESDT {
		// The existing normal activation fixture targets the required native
		// FT pair; no role is assigned here. The expected digest is the
		// independently framed TERMINAL_SAFE_V1 target, not a placeholder.
		frame := drwaBuilders.Frame
		holders := frame(qualSP238HSupplyOrigin)
		ceb.TokenAdminRoleBindings = frame([]byte("DRWA/TOKEN_ADMIN_ROLE_BINDINGS/experimental1"),
			frame(frame([]byte(core.ESDTRoleLocalBurn), holders), frame([]byte(core.ESDTRoleLocalMint), holders)))
		flags := make([]byte, 12)
		flags[8] = 1 // CanAddSpecialRoles, required by the native property profile.
		ceb.ExpectedTokenAdminStateHash = hash(frame([]byte("DRWA/TOKEN_ADMIN_STATE/experimental1"), token,
			drwaBuilders.U64(1), drwa.ReservedManagerAddress(), []byte(core.FungibleESDT),
			[]byte("TERMINAL_SAFE_V1"), flags, ceb.TokenAdminRoleBindings, drwaBuilders.U32(w.shards.NumberOfShards())))
	}
	genesis := ceb.Body(hash)
	signed := drwaBuilders.Signed{Domain: reached.domain, Scope: scope, Token: token, IntentID: reached.registered.intentID,
		Commitment: []byte("off-chain-evidence-commitment"), GenesisHash: hash(genesis), NotBefore: 1234540, Until: 1234620}
	cert := func(slot int) []byte {
		if a.maximal {
			return drwaBuilders.ActivationCertificate(hash, slot, sets[slot], signed, 0, nil, a.proofSigners...)
		}
		return drwaBuilders.ActivationCertificate(hash, slot, sets[slot], signed, 0, nil)
	}
	certificates := drwaBuilders.Frame(cert(0), cert(1), cert(2))
	if a.maximal {
		// The write route frames token, intent, CEB and all certificates in
		// one RecordBytes item. Fill the last reachable CEB byte without
		// borrowing capacity from an independently measured fixture.
		for n := len(ceb.Manifest.ID) + 1; n <= 4096; n++ {
			trial := ceb
			trial.Manifest.ID = bytes.Repeat([]byte{'m'}, n)
			body := trial.Body(hash)
			if len(body) > 3128 || len(drwaBuilders.Frame(token, reached.registered.intentID, body, certificates)) > 4096 {
				break
			}
			ceb, genesis = trial, body
			signed.GenesisHash = hash(genesis)
			certificates = drwaBuilders.Frame(cert(0), cert(1), cert(2))
		}
		require.LessOrEqual(t, len(drwaBuilders.Frame(token, reached.registered.intentID, genesis, certificates)), 4096)
	}

	a.reached, a.token, a.hash, a.sets, a.ceb, a.genesis, a.certificates = reached, token, hash, sets, ceb, genesis, certificates
	a.shard = w.shards.ComputeId(issuer)

	// The installation of the token's two programme authority sets, by the
	// product's driver through the system VM: each set signs its
	// installation for this token and intent.
	tokenKey := []byte(core.ProtectedKeyPrefix + "DRWA@programAuthority@token@" + string(token))
	require.Empty(t, a.value(w.node.user, tokenKey))
	var proofs [][]byte
	for i := 0; i < 2; i++ {
		message := drwaBuilders.InstallationMessage(reached.domain, token, reached.registered.intentID, reached.registered.digest, sets[i], 1234540, 1234620)
		proofs = append(proofs, drwaBuilders.Envelope(hash, message, sets[i].Keys, 0, 2, 4))
	}
	install := qualSP225ESDTCall(drwa.ProgrammeAuthorityInstallFunctionName, token, drwaBuilders.Frame(proofs...))
	install.CurrentTxHash, install.GasProvided = hash([]byte("install")), 1<<30
	one := qualSP225ESDTCall(drwa.ProgrammeAuthorityInstallFunctionName, token, drwaBuilders.Frame(proofs[0]))
	one.CurrentTxHash, one.GasProvided = install.CurrentTxHash, 1<<30
	qualSP238HDRWARefusal(t, reached.run(one), "one proof for two sets")
	installed := reached.run(install)
	require.Equal(t, vmcommon.Ok, installed.ReturnCode, installed.ReturnMessage)
	require.Equal(t, drwaBuilders.Installation(hash, sets[0], sets[1]), a.value(w.node.user, tokenKey),
		"the product's installation record is the one the builders frame")
	note("the installation record (product-written)", tokenKey)
	for i, name := range []string{"the admission set's installed body (product-written)", "the Program Administration set's installed body (product-written)"} {
		key := []byte(core.ProtectedKeyPrefix + "DRWA@programAuthority@set@" + string(sets[i].BodyHash))
		require.Equal(t, sets[i].Body, a.value(w.node.user, key))
		note(name, key)
	}
	note("the action-class list (written by the product's genesis)", []byte(core.ProtectedKeyPrefix+"DRWA@param@actionClasses"))
	return a
}

// C2: the activation on the world in which every node is built by the
// production factory (SP2-38), continuing the registration path of
// qualSP238HPathTo. A signed original of the issuer, checked by the real
// intercepted transaction and pooled with its receipt, carries the genesis CEB
// body and three certificates through the preprocessor, the metachain
// transaction processor and the lease to the activation entry the factory
// registered; the entry verifies the certificates against the authority
// heads and the decision, reads the action-class list the product's genesis
// wrote, completes the readiness phase the three shards were credited in and
// writes the token's activation. Then DRWAReplicateActivationState through
// the system VM sends it to the three shards, and each factory-built shard
// applies its call through its hook and holds the five kinds of record with
// the metachain's bytes.
//
// Every byte the test supplies comes from testscommon/drwaBuilders (equal to
// process/drwa's fixtures by that package's equality test); the node's
// product readers accept them. What no product transaction can produce today
// is PLANTED, in the registering function below:
//   - the admission head and the independent head of the programme scope,
//     their version records and the issuer's admission decision (no ingress);
//   - the registration's records (consumed intent, association, Activation
//     record, readiness phase) and the token's registry records (member,
//     entry, count), which the registration transaction writes;
//
// and, from the path: the token record, the member's funding, the open-effect
// accumulator, the constructed finalisation. The action-class list is the
// product genesis's own write from a minimum the test SET (no product code
// fills it). The token's two authority sets are installed by the product's
// DRWAInstallProgramAuthority driver. After the shards' application each
// shard's callback gives its leg its one outcome on the metachain. STOPS
// there: the activation opens no phase of its own to acknowledge - the
// token's lifecycle is SETUP, and the next phases are the setup flow's, whose
// operations this world does not install.
func TestQualSP238ActivationOnTheFactoryBuiltWorld(t *testing.T) {
	qualSP238HActivationNew(t).activateAndReplicate()
}

// activateAndReplicate sends the issuer's activation, replicates it to the
// three shards, has each shard apply it and runs each shard's callback, with
// every assertion of the C2 path. It returns the materials the replication
// carried (the manifest/profile's, then the other dependencies' in the body's
// order). Afterwards the token's lifecycle is SETUP on the metachain and on
// every shard, and every leg of the activation-state call has its outcome.
func (a *qualSP238HActivation) activateAndReplicate() [][]byte {
	t := a.t
	t.Helper()
	reached, w, token, hash, genesis, ceb := a.reached, a.reached.lease, a.token, a.hash, a.genesis, a.ceb
	last, err, outcome := a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last, "the transaction is processed")
	require.NotEmpty(t, outcome)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	require.NoError(t, w.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
	status, bitmap := reached.phaseStatus()
	require.Equal(t, "COMPLETE", status, "the activation completed the phase every shard had been credited in")
	require.Equal(t, []byte{7}, bitmap)
	carriers := append([]*smartContractResult.SmartContractResult(nil), a.carriers...)
	require.Len(t, carriers, 3, "the original activation transaction funds and emits every initial leg")
	for _, carrier := range carriers {
		require.Equal(t, uint64(60000+9000+51000), carrier.GasLimit, "configured destination, outcome and completion are prepaid")
		require.Zero(t, carrier.Value.Sign())
	}

	// The metachain's records of the activation.
	frame, epoch := drwaBuilders.Frame, drwaBuilders.U64(1)
	replicaKey := []byte(core.ProtectedKeyPrefix + "DRWA@registration@activation@" + string(token))
	bodyKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@CEB@"), frame(token, epoch)...)
	pointerKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@currentCEB@"), frame(token)...)
	lifecycleKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), frame(token)...)
	value := a.value
	meta := w.node.user
	metaRecord := value(meta, replicaKey)
	require.NotEmpty(t, metaRecord)
	require.NotEqual(t, frame(token, reached.registered.intentID, []byte("BootstrapDeny")), metaRecord, "the Activation record is no longer BootstrapDeny")
	require.Equal(t, genesis, value(meta, bodyKey), "the genesis CEB body the original carried")
	require.Equal(t, frame(epoch, hash(genesis)), value(meta, pointerKey))
	require.Equal(t, frame(token, epoch, []byte("SETUP")), value(meta, lifecycleKey))
	// The same original again is a denial: the token is activated.
	_, err, again := a.send()
	require.NoError(t, err)
	require.Len(t, again, 1)
	require.True(t, strings.HasSuffix(again[0], "|DRWA operation refused"), "%q", again[0])

	// The activation's replication, by the driver through the system VM: the
	// materials of the manifest/profile and of the other dependencies, in the
	// body's order.
	materials := a.materials()
	others := append([]drwaBuilders.Reference(nil), ceb.Dependencies...)
	sort.Slice(others, func(i, j int) bool {
		return bytes.Compare(frame(others[i].Kind, others[i].ID, others[i].Version), frame(others[j].Kind, others[j].ID, others[j].Version)) < 0
	})
	// DEFECTS item 32: the metachain retains the dependency materials it
	// replicates, under the gate's keys. The two authority materials are
	// already there from the bootstrap state's replication, with the bytes
	// every shard holds. D1 A now requires the other materials and the
	// metachain's complete dependency resolution in the original activation.
	dependencyKey := func(kind, id, version []byte) []byte {
		return append([]byte(core.ProtectedKeyPrefix+"DRWA@dependency@"), frame(kind, id, version)...)
	}
	var authorityKeys [][]byte
	for _, set := range a.sets[:2] {
		key := dependencyKey(append([]byte("authority:"), set.Role...), set.ID, set.Version)
		authorityKeys = append(authorityKeys, key)
		held := value(meta, key)
		require.Equal(t, frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), set.Body), held, "the hash preimage of the set body")
		for _, s := range reached.shards {
			require.Equal(t, value(s.store, key), held, "the bytes every shard holds")
		}
	}
	otherKeys := [][]byte{dependencyKey([]byte("manifest-profile"), ceb.Manifest.ID, ceb.Manifest.Version)}
	for _, other := range others {
		otherKeys = append(otherKeys, dependencyKey(other.Kind, other.ID, other.Version))
	}
	for i, key := range otherKeys {
		require.Equal(t, materials[i], value(meta, key), "the original retains every supplied material")
	}
	gate := w.owners.lifecycleSeal.Dependencies()
	_, _, err = gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err, "the original resolves all materials on the metachain")
	replicate := qualSP225ESDTCall(drwa.ActivationStateReplicateFunctionName, append([][]byte{token}, materials...)...)
	replicate.CurrentTxHash, replicate.GasProvided = hash([]byte("replicate the activation")), 1<<30
	short := qualSP225ESDTCall(drwa.ActivationStateReplicateFunctionName, token)
	short.CurrentTxHash, short.GasProvided = replicate.CurrentTxHash, 1<<30
	qualSP238HDRWARefusal(t, reached.run(short), "without the materials")
	wrong := qualSP225ESDTCall(drwa.ActivationStateReplicateFunctionName, token, materials[0], []byte("another material"), materials[2])
	wrong.CurrentTxHash, wrong.GasProvided = replicate.CurrentTxHash, 1<<30
	qualSP238HDRWARefusal(t, reached.run(wrong), "a material that is not the reference's")
	for i, key := range otherKeys {
		require.Equal(t, materials[i], value(meta, key), "a refused replication changes no retained material")
	}
	qualSP238HDRWARefusal(t, reached.run(replicate), "a separate initial payer is no longer admitted")
	for i, key := range otherKeys {
		require.Equal(t, materials[i], value(meta, key), "the metachain retains the material it sends")
	}
	// The metachain's gate now resolves the current CEB with its complete
	// dependency set: the commitment over the body's five references.
	cebHash, dependencies, err := gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	require.Equal(t, hash(genesis), cebHash)
	references := []drwaBuilders.Reference{{Kind: []byte("manifest-profile"), ID: ceb.Manifest.ID, Version: ceb.Manifest.Version, Hash: ceb.Manifest.Hash}}
	references = append(references, others...)
	for _, set := range a.sets[:2] {
		references = append(references, drwaBuilders.Reference{Kind: append([]byte("authority:"), set.Role...), ID: set.ID, Version: set.Version, Hash: set.BodyHash})
	}
	require.Equal(t, drwaBuilders.DependencyCommitment(hash, references...), dependencies)
	require.NoError(t, gate.VerifyCurrent(token, 1, cebHash, dependencies))
	native := qualLEAD67BWorldOver(t, w, reached.shards)
	for shardID := uint32(0); shardID < 3; shardID++ {
		s := reached.shards[shardID]
		require.Empty(t, value(s.store, bodyKey), "shard %d", shardID)
		var calls []*smartContractResult.SmartContractResult
		for _, carrier := range carriers {
			if w.shards.ComputeId(carrier.RcvAddr) == shardID {
				calls = append(calls, carrier)
			}
		}
		require.Len(t, calls, 1)
		require.True(t, bytes.HasPrefix(calls[0].Data, []byte(drwa.ActivationStateFunctionName+"@")))
		_, end, evalErr := qualSP224Evaluate(t, s.hook, qualSP224Header(shardID, 12, 460, 1234999))
		require.NoError(t, evalErr)
		code, applyErr := native.shards[shardID].scrs.ProcessSmartContractResult(calls[0])
		require.NoError(t, applyErr)
		require.Equal(t, vmcommon.Ok, code)
		end()
		// The five kinds of record, each with the metachain's bytes.
		require.Equal(t, metaRecord, value(s.store, replicaKey), "shard %d: the Activation record replica", shardID)
		require.Equal(t, genesis, value(s.store, bodyKey), "shard %d", shardID)
		require.Equal(t, value(meta, pointerKey), value(s.store, pointerKey), "shard %d", shardID)
		require.Equal(t, value(meta, lifecycleKey), value(s.store, lifecycleKey), "shard %d", shardID)
		references := append([]drwaBuilders.Reference{{Kind: []byte("manifest-profile"), ID: ceb.Manifest.ID, Version: ceb.Manifest.Version}}, others...)
		for i, reference := range references {
			key := append([]byte(core.ProtectedKeyPrefix+"DRWA@dependency@"), frame(reference.Kind, reference.ID, reference.Version)...)
			require.Equal(t, materials[i], value(s.store, key), "shard %d: the material of %s", shardID, reference.Kind)
			require.Equal(t, value(meta, key), value(s.store, key), "shard %d: the metachain's bytes", shardID)
		}
	}
	// Each shard's callback of the activation-state call, through the
	// metachain's system VM: the leg's one outcome on the production funding
	// owner, paid at the retained completion entry (51000 of the schedule the
	// test set) from the gas the callback carries. Before it the leg is open
	// and can be sent again; a callback with less gas than the completion is
	// not taken (the contract answers it as any unknown function) and leaves
	// the leg open; after the outcome the same callback changes nothing and
	// is not charged, and the leg cannot be sent again.
	callback := func(shardID uint8, gas uint64) *vmcommon.ContractCallInput {
		caller := bytes.Clone(core.SystemAccountAddress)
		caller[len(caller)-1] = shardID
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: big.NewInt(0), GasProvided: gas,
			CallType: vmData.AsynchronousCallBack, Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(drwa.ActivationStateFunctionName), token},
			CurrentTxHash: hash([]byte("callback"))}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	}
	for shardID := uint8(0); shardID < 3; shardID++ {
		redrive := func(label string) *vmcommon.VMOutput {
			call := qualSP225ESDTCall(drwa.ActivationStateRedriveFunctionName, append([][]byte{token, {0, 0, 0, shardID}}, materials...)...)
			call.CurrentTxHash, call.GasProvided = hash([]byte(label)), 1<<30
			return reached.run(call)
		}
		resent := redrive("redrive before the outcome")
		require.Equal(t, vmcommon.Ok, resent.ReturnCode, "shard %d: %s", shardID, resent.ReturnMessage)
		again := qualSP222Released(t, resent, shardID)
		require.Len(t, again, 1, "shard %d", shardID)
		require.Equal(t, drwa.ActivationStateFunctionName, again[0].Function)
		require.Equal(t, vmcommon.FunctionNotFound, reached.run(callback(shardID, 50999)).ReturnCode, "shard %d: less gas than the completion", shardID)
		require.Equal(t, vmcommon.Ok, redrive("redrive after the short callback").ReturnCode, "shard %d: the leg is still open", shardID)
		first := reached.run(callback(shardID, 60000))
		require.Equal(t, vmcommon.Ok, first.ReturnCode, "shard %d: %s", shardID, first.ReturnMessage)
		require.Equal(t, uint64(9000), first.GasRemaining, "shard %d: the completion is paid from the callback's gas", shardID)
		repeat := reached.run(callback(shardID, 60000))
		require.Equal(t, vmcommon.Ok, repeat.ReturnCode, "shard %d", shardID)
		require.Equal(t, uint64(60000), repeat.GasRemaining, "shard %d: a leg has one outcome; the repeat is not charged", shardID)
		qualSP238HDRWARefusal(t, redrive("redrive after the outcome"), "shard %d: the leg has its outcome", shardID)
	}
	// The activation left the token's lifecycle at SETUP on the metachain and
	// on every shard; nothing here moved it.
	require.Equal(t, frame(token, epoch, []byte("SETUP")), value(meta, lifecycleKey))
	return materials
}

// The list of what the activation requires of the metachain's state on a
// factory-built node, made durable. The world supplies SIXTEEN records for
// the activation; each is removed in turn, the removal committed, and the
// issuer's otherwise exact activation sent.
//
// FOURTEEN are required - the admission head and its version record, the
// independent head and its version record, the issuer's admission decision,
// the registration's four records (consumed intent, association, Activation
// record, readiness phase), the registry member, the installation record and
// the two installed set bodies (written here by the product's driver), and
// the action-class list (written by the product's genesis): without any one
// of them the activation is an ordinary denial - processed, the error
// returned to the sender, no fatal state, and the metachain's committed
// state root unchanged by it.
//
// TWO are NOT required by the activation: the registry's COUNT and the
// token's ordinal ENTRY, which a registration writes in the same journal as
// the member. With either removed the activation SUCCEEDS: it reads the
// member only. That is pinned here as the product's present behaviour, not
// as a requirement: it is DEFECTS item 31, with the owner (reading:
// evidence/sp2_38_part4_h_20261129/DEFECT31_REGISTRY_COUNT_ENTRY_READING.md).
// A change of the activation's precheck moves these two cases, loudly.
//
// The list is exact in both directions: a supplied record this test does not
// classify fails the count below.
func TestQualSP238ActivationIsDeniedWithoutEachPrerequisite(t *testing.T) {
	names := qualSP238HActivationNew(t).names
	require.Len(t, names, 16)
	notRequired := map[string]bool{"the registry count": true, "the registry entry": true}
	required := 0
	for _, name := range names {
		a := qualSP238HActivationNew(t)
		meta := a.reached.lease.node.user
		key := a.planted[name]
		require.NotEmpty(t, a.value(meta, key), name)
		account, err := meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, nil))
		require.NoError(t, meta.SaveAccount(account))
		before, err := meta.Commit()
		require.NoError(t, err)
		require.Empty(t, a.value(meta, key), name)

		last, err, outcome := a.send()
		require.NoError(t, err, name)
		require.Equal(t, 0, last, name)
		require.NoError(t, a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError(), name)
		if notRequired[name] {
			// DEFECTS item 31: present behaviour, not a requirement.
			require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%s: %q", name, outcome)
			status, _ := a.reached.phaseStatus()
			require.Equal(t, "COMPLETE", status, name)
			continue
		}
		required++
		require.Len(t, outcome, 1, name)
		require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%s: %q", name, outcome[0])
		after, err := meta.Commit()
		require.NoError(t, err)
		require.Equal(t, before, after, "%s: the refused activation wrote nothing", name)
	}
	require.Equal(t, 14, required)
	// The control: nothing removed, the same world's activation succeeds.
	a := qualSP238HActivationNew(t)
	_, err, outcome := a.send()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
}

// SP2-37's seal origin on a metachain the PRODUCT produced (DEFECTS item 32;
// evidence the earlier row did not have: its metachain worlds had the CEB's
// materials installed on the gate by the test). After the product's
// registration path, installation, activation and replications - nothing of
// the CEB or its dependencies planted on the metachain's gate - the seal
// origin the factory built derives the coordinates of each setup phase from
// the metachain's own state, and its VerifyTransition accepts the binding
// over them with the gate's own dependency commitment: the origin's
// VerifyCurrent passes. A binding with another dependency hash is refused.
func TestQualSP237SealOriginResolvesTheCurrentCEBOnAProductActivatedMetachain(t *testing.T) {
	a := qualSP238HActivationNew(t)
	origin := a.reached.lease.owners.lifecycleSeal
	require.NotNil(t, origin)
	_, _, err := origin.Dependencies().VerifyCurrentEpoch(a.token, 1)
	require.Error(t, err, "before the activation there is no current CEB")
	a.activateAndReplicate()
	cebHash, dependencies, err := origin.Dependencies().VerifyCurrentEpoch(a.token, 1)
	require.NoError(t, err)
	require.Equal(t, a.hash(a.genesis), cebHash)
	// Which phases have coordinates is the lifecycle's: SETUP_READY_ACK
	// belongs to lifecycle SETUP, where the token is; the seal's phase and the
	// quiescence phase belong to SETUP_SEALED, which only the seal operation
	// reaches. Exactly the first verifies here; the other two have none.
	phases := drwa.SetupPhaseNames()
	require.Equal(t, []string{"SETUP_READY_ACK", "SETUP_SEALED", "DRWAQuiescenceAck"}, phases)
	for _, phase := range phases[1:] {
		_, _, _, _, _, _, coordinatesErr := origin.SetupPhaseCoordinates(a.token, phase)
		require.ErrorIs(t, coordinatesErr, drwa.ErrLifecycleSeal, phase)
	}
	phase := phases[0]
	action, digest, target, lineage, predecessor, epoch, err := origin.SetupPhaseCoordinates(a.token, phase)
	require.NoError(t, err)
	require.Equal(t, uint64(1), epoch)
	require.Equal(t, cebHash, digest)
	binding := drwa.ConvergenceBinding{Family: []byte(drwa.ConvergenceFamilySetup), Action: action, Digest: digest, Phase: []byte(phase),
		Token: a.token, Version: epoch, Target: target, Dependencies: dependencies, Shards: []uint32{0, 1, 2},
		RequiredSet: a.hash(drwaBuilders.Frame(drwaBuilders.U32(0), drwaBuilders.U32(1), drwaBuilders.U32(2))), Lineage: lineage,
		Predecessor: predecessor}
	require.NoError(t, origin.VerifyTransition(binding))
	binding.Dependencies = a.hash([]byte("another dependency set"))
	require.Error(t, origin.VerifyTransition(binding))
}

// On a metachain node the production factory built, the two producers of the
// replications HAVE the node's retained-record limits (DEFECTS item 32): the
// limits can be set once only, and a second setting of either is refused -
// so the first was the factory's, in installDRWAPhaseDrivers. An owner
// without limits would store nothing on the metachain and return the node to
// the defect silently; the effect of the limits (the five items stored by the
// two replications) is asserted in the activation test above.
func TestQualSP238FactoryGivesTheReplicationProducersTheirRetentionLimits(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	owners := qualSP238HLeaseNew(t, genesis).owners
	require.NotNil(t, owners.bootstrapState)
	require.NotNil(t, owners.activationState)
	limits := drwa.RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 50}
	require.ErrorIs(t, owners.bootstrapState.SetDependencyLimits(limits), drwa.ErrBootstrapState, "set by the factory")
	require.ErrorIs(t, owners.activationState.SetDependencyLimits(limits), drwa.ErrActivationState, "set by the factory")
}

// The original activation must refuse if the authoritative native record
// has not yet been materialized. The normal factory fixture supplies the
// candidate target and existing independent approvals, not native record
// evidence. No SETUP assignment or role change is performed by this test.
func TestQualF5NativeActivationRequiresActualFTAdminRecord(t *testing.T) {
	a := qualSP238HActivationNew(t)
	meta := a.reached.lease.node.user
	raw, err := meta.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	account := raw.(state.UserAccountHandler)
	stored, _, err := account.RetrieveValue(a.token)
	require.NoError(t, err)
	require.NotEmpty(t, stored)
	require.NoError(t, account.SaveKeyValue(a.token, nil))
	require.NoError(t, meta.SaveAccount(raw))
	before, err := meta.Commit()
	require.NoError(t, err)

	last, err, outcome := a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.Len(t, outcome, 1)
	require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome)
	require.NoError(t, a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
	after, err := meta.Commit()
	require.NoError(t, err)
	require.Equal(t, before, after)
	status, _ := a.reached.phaseStatus()
	require.NotEqual(t, "COMPLETE", status)
}
