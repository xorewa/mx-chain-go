package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38, Part A L2347-2351: before activation the exact programme authority
// sets bound by a registered token's Bootstrap Intent are installed into
// metachain authority state, each newly introduced set with a threshold proof
// of its own members, and activation reads only installed sets. The world is
// a real registration through the processor (the lease world); the intent of
// the fixtures proposes two sets, the admission set and the Program
// Administration set, whose keys the fixtures hold.

type sp238Installation struct {
	*sp238Registration
	owner *ProgrammeAuthorityInstallation
	token []byte
	sets  []registrationApprovalAuthority
	keys  [][]stded.PrivateKey
}

func sp238InstallationNew(t *testing.T) *sp238Installation {
	t.Helper()
	return sp238InstallationForPlan(t, nil)
}

// Same registration and installation world, with the issuer's fixture plan
// chosen before the canonical intent and its approvals are constructed.
func sp238InstallationForPlan(t *testing.T, plan []byte) *sp238Installation {
	t.Helper()
	return sp238InstallationForPlanWithTrie(t, plan, false)
}

func sp238InstallationForPlanWithTrie(t *testing.T, plan []byte, auto bool) *sp238Installation {
	t.Helper()
	r := sp238WorldNewWithTrie(t, false, 1000, nil, auto, plan)
	r.install()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	w := &sp238Installation{sp238Registration: r, sets: []registrationApprovalAuthority{r.ctx.admission, r.ctx.pa},
		keys: [][]stded.PrivateKey{r.keys["REGISTER_TOKEN_ADMISSION"], r.keys["PROGRAM_ADMINISTRATION"]}}
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	w.token = intent.tokenID
	w.owner, err = NewProgrammeAuthorityInstallation(w.args())
	require.NoError(t, err)
	return w
}

func (w *sp238Installation) args() ArgsProgrammeAuthorityInstallation {
	return ArgsProgrammeAuthorityInstallation{Accounts: w.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Time: w.w.hook, Domain: func() []byte { return []byte(w.domain) },
		Limits:      RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, MaxValidity: 100, Gas: 1000}
}

// message is the installation message of set i, written here from the
// documented field order with the test framing.
func (w *sp238Installation) message(i int, token []byte, notBefore, notAfter uint64) []byte {
	set := w.sets[i]
	return qualRecordFrame([]byte("DRWA/PROGRAM_AUTHORITY_INSTALL/candidate1"), []byte(sp238Domain), token, w.ctx.intentID, w.ctx.intentHash,
		set.role, set.setID, set.version, set.bodyHash, qualA38U64(notBefore), qualA38U64(notAfter))
}

// proof signs set i's message for the window [950, 1040] (the block is at 1000).
func (w *sp238Installation) proof(i int, signers ...uint64) []byte {
	if len(signers) == 0 {
		signers = []uint64{0, 2, 4}
	}
	return qualA38Envelope(w.message(i, w.token, 950, 1040), w.keys[i], signers...)
}

func (w *sp238Installation) installed() ([][]byte, [][]byte, []byte, error) {
	return InstalledProgrammeAuthoritySets(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, w.token)
}

// refused runs an installation that must be refused and leave nothing.
func (w *sp238Installation) refused(label string, install func() (uint64, error)) {
	w.t.Helper()
	root, journal := qualSP224State(w.t, w.w.store.qualNativeStore)
	count, size := w.budget()
	remaining, err := install()
	require.ErrorIs(w.t, err, ErrProgrammeAuthorityInstallation, label)
	require.Zero(w.t, remaining, label)
	after, afterJournal := qualSP224State(w.t, w.w.store.qualNativeStore)
	require.Equal(w.t, root, after, label)
	require.Equal(w.t, journal, afterJournal, label)
	afterCount, afterSize := w.budget()
	require.Equal(w.t, count, afterCount, label)
	require.Equal(w.t, size, afterSize, label)
	_, _, _, readErr := w.installed()
	require.ErrorIs(w.t, readErr, ErrProgrammeAuthorityInstallation, label)
}

func TestQualSP238ProgrammeAuthoritySetsAreInstalledBeforeActivation(t *testing.T) {
	w := sp238InstallationNew(t)
	_, _, _, err := w.installed()
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, "a registered token has no installed sets until they are installed")

	both := [][]byte{w.proof(0), w.proof(1)}
	count, _ := w.budget()
	remaining, err := w.owner.Install(w.token, both, 1500)
	require.NoError(t, err)
	require.EqualValues(t, 500, remaining)
	bodies, hashes, bundle, err := w.installed()
	require.NoError(t, err)
	require.Equal(t, [][]byte{w.ctx.admission.body, w.ctx.pa.body}, bodies, "the intent's sets, in the intent's order")
	require.Equal(t, [][]byte{w.ctx.admission.bodyHash, w.ctx.pa.bodyHash}, hashes)
	after, _ := w.budget()
	require.Equal(t, count+3, after, "two set items and the token's item, under the retained budget")
	// The bundle is the dependency commitment the bootstrap readiness phase of
	// this token names (one definition, Lane H's bootstrapAuthorityReferences).
	records, err := newRegistrationRecords(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	decoder, err := newAuthorityBodyCodec(records, authorityBodyBounds{4096, 2048, 64, 8})
	require.NoError(t, err)
	intent, err := records.intent(w.ctx.intentID)
	require.NoError(t, err)
	phase, err := bootstrapReadinessTransition(records, decoder, w.token, intent, ReservedManagerAddress(), 3)
	require.NoError(t, err)
	// Owner decision 76: the phase's authority/profile dependency commitment
	// is that bundle with the intent's three profile values.
	require.Equal(t, phase.dependencies, qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), bundle,
		intent.body.creationProfile, intent.body.publicSchemaProfile, intent.body.networkProfile)))
	// Copies each time.
	bodies[0][0] ^= 1
	again, _, _, err := w.installed()
	require.NoError(t, err)
	require.Equal(t, w.ctx.admission.body, again[0])

	// Installed once: neither repeated nor replaced.
	root, journal := qualSP224State(t, w.w.store.qualNativeStore)
	_, err = w.owner.Install(w.token, both, 1500)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	_, err = w.owner.Install(w.token, [][]byte{nil, nil}, 1500)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	sameRoot, sameJournal := qualSP224State(t, w.w.store.qualNativeStore)
	require.Equal(t, root, sameRoot)
	require.Equal(t, journal, sameJournal)

	// The reader refuses a store that does not hold exactly what was installed.
	system := func(key, value []byte) { sp238Put(t, w.w.store, key, value) }
	setKey := append([]byte(programmeAuthoritySetPrefix), w.ctx.pa.bodyHash...)
	tokenKey := append([]byte(programmeAuthorityTokenPrefix), w.token...)
	record := w.system(tokenKey)
	for label, corrupt := range map[string]func(){
		"a set's body is missing":        func() { system(setKey, nil) },
		"a set's body is another body":   func() { system(setKey, w.ctx.admission.body) },
		"a set's body is no body":        func() { system(setKey, []byte("no authority body")) },
		"the token's item lists one set": func() { system(tokenKey, qualRecordFrame(bundle, qualRecordFrame(w.ctx.admission.bodyHash))) },
		"the token's item has another bundle hash": func() {
			system(tokenKey, qualRecordFrame(bytes.Repeat([]byte{7}, 32), qualRecordFrame(w.ctx.admission.bodyHash, w.ctx.pa.bodyHash)))
		},
		"the token's item is no record": func() { system(tokenKey, []byte("corrupt")) },
	} {
		snapshot := w.w.store.JournalLen()
		corrupt()
		_, _, _, err = w.installed()
		require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, label)
		require.NoError(t, w.w.store.RevertToSnapshot(snapshot))
	}
	require.Equal(t, record, w.system(tokenKey))
	_, _, _, err = InstalledProgrammeAuthoritySets(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, []byte("OTHER-abcdef"))
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, "another token has nothing installed")
	_, _, _, err = InstalledProgrammeAuthoritySets(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, []byte("not a token"))
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
	_, _, _, err = InstalledProgrammeAuthoritySets(nil, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, w.token)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation)
}

func TestQualSP238ProgrammeAuthorityInstallationRefusals(t *testing.T) {
	w := sp238InstallationNew(t)
	good := func() [][]byte { return [][]byte{w.proof(0), w.proof(1)} }
	sign := func(i int, message []byte, keys []stded.PrivateKey, signers ...uint64) []byte {
		return qualA38Envelope(message, keys, signers...)
	}
	cases := map[string]func() (uint64, error){
		"less gas than the installation costs": func() (uint64, error) { return w.owner.Install(w.token, good(), 999) },
		"a token never registered":             func() (uint64, error) { return w.owner.Install([]byte("OTHER-abcdef"), good(), 1500) },
		"not a token identifier":               func() (uint64, error) { return w.owner.Install([]byte("x"), good(), 1500) },
		"one proof for two sets":               func() (uint64, error) { return w.owner.Install(w.token, good()[:1], 1500) },
		"three proofs for two sets":            func() (uint64, error) { return w.owner.Install(w.token, append(good(), w.proof(1)), 1500) },
		"no proof for a newly introduced set":  func() (uint64, error) { return w.owner.Install(w.token, [][]byte{w.proof(0), nil}, 1500) },
		"the proofs exchanged":                 func() (uint64, error) { return w.owner.Install(w.token, [][]byte{w.proof(1), w.proof(0)}, 1500) },
		"two signatures of five":               func() (uint64, error) { return w.owner.Install(w.token, [][]byte{w.proof(0), w.proof(1, 0, 2)}, 1500) },
		"a set's message signed by the other set's members": func() (uint64, error) {
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, w.message(1, w.token, 950, 1040), w.keys[0], 0, 2, 4)}, 1500)
		},
		"a proof for another token": func() (uint64, error) {
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, w.message(1, []byte("OTHER-abcdef"), 950, 1040), w.keys[1], 0, 2, 4)}, 1500)
		},
		"a proof not yet valid at the block": func() (uint64, error) {
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, w.message(1, w.token, 1001, 1090), w.keys[1], 0, 2, 4)}, 1500)
		},
		"a proof expired at the block": func() (uint64, error) {
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, w.message(1, w.token, 900, 999), w.keys[1], 0, 2, 4)}, 1500)
		},
		"a window longer than the bound": func() (uint64, error) {
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, w.message(1, w.token, 950, 1051), w.keys[1], 0, 2, 4)}, 1500)
		},
		"a proof that is no envelope": func() (uint64, error) { return w.owner.Install(w.token, [][]byte{w.proof(0), []byte("proof")}, 1500) },
		"a message of ten fields": func() (uint64, error) {
			fields := qualA38Split(w.message(1, w.token, 950, 1040))
			return w.owner.Install(w.token, [][]byte{w.proof(0), sign(1, qualRecordFrame(fields[:10]...), w.keys[1], 0, 2, 4)}, 1500)
		},
		"the node has no deployment identity": func() (uint64, error) {
			w.domain = ""
			defer func() { w.domain = sp238Domain }()
			return w.owner.Install(w.token, good(), 1500)
		},
		"the node's domain is another network's": func() (uint64, error) {
			w.domain = "another-domain"
			defer func() { w.domain = sp238Domain }()
			return w.owner.Install(w.token, good(), 1500)
		},
		"no owner": func() (uint64, error) { return (*ProgrammeAuthorityInstallation)(nil).Install(w.token, good(), 1500) },
	}
	for label, install := range cases {
		w.refused(label, install)
	}

	// A set that is already installed is not newly introduced: it comes
	// without a proof, and it must be the body the store holds.
	setKey := append([]byte(programmeAuthoritySetPrefix), w.ctx.admission.bodyHash...)
	snapshot := w.w.store.JournalLen()
	sp238Put(t, w.w.store, setKey, w.ctx.admission.body)
	_, err := w.owner.Install(w.token, good(), 1500)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, "a proof for a set that is already installed")
	inner := w.w.store.JournalLen()
	sp238Put(t, w.w.store, setKey, w.ctx.pa.body)
	_, err = w.owner.Install(w.token, [][]byte{nil, w.proof(1)}, 1500)
	require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, "another body is installed under the set's hash")
	require.NoError(t, w.w.store.RevertToSnapshot(inner))
	remaining, err := w.owner.Install(w.token, [][]byte{nil, w.proof(1)}, 1500)
	require.NoError(t, err)
	require.EqualValues(t, 500, remaining)
	bodies, _, _, err := w.installed()
	require.NoError(t, err)
	require.Equal(t, [][]byte{w.ctx.admission.body, w.ctx.pa.body}, bodies)
	require.NoError(t, w.w.store.RevertToSnapshot(snapshot))

	// Construction.
	for label, change := range map[string]func(*ArgsProgrammeAuthorityInstallation){
		"no store":          func(a *ArgsProgrammeAuthorityInstallation) { a.Accounts = nil },
		"no time source":    func(a *ArgsProgrammeAuthorityInstallation) { a.Time = nil },
		"no domain":         func(a *ArgsProgrammeAuthorityInstallation) { a.Domain = nil },
		"no record limit":   func(a *ArgsProgrammeAuthorityInstallation) { a.Limits.Records = 0 },
		"no byte limit":     func(a *ArgsProgrammeAuthorityInstallation) { a.Limits.RetainedBytes = 0 },
		"no rate limit":     func(a *ArgsProgrammeAuthorityInstallation) { a.Limits.NewRecordsPerEpoch = 0 },
		"no record bytes":   func(a *ArgsProgrammeAuthorityInstallation) { a.RecordBytes = 0 },
		"no field bytes":    func(a *ArgsProgrammeAuthorityInstallation) { a.FieldBytes = 0 },
		"no role bytes":     func(a *ArgsProgrammeAuthorityInstallation) { a.RoleBytes = 0 },
		"no member bound":   func(a *ArgsProgrammeAuthorityInstallation) { a.MaxMembers = 0 },
		"no validity bound": func(a *ArgsProgrammeAuthorityInstallation) { a.MaxValidity = 0 },
		"no gas":            func(a *ArgsProgrammeAuthorityInstallation) { a.Gas = 0 },
	} {
		args := w.args()
		change(&args)
		owner, buildErr := NewProgrammeAuthorityInstallation(args)
		require.ErrorIs(t, buildErr, ErrProgrammeAuthorityInstallation, label)
		require.Nil(t, owner, label)
	}
	require.False(t, w.owner.IsInterfaceNil())
	require.True(t, (*ProgrammeAuthorityInstallation)(nil).IsInterfaceNil())
}

// The installation as a driver operation of the ESDT contract:
// DRWAInstallProgramAuthority@token@proofs, any caller that is not a
// smart-contract address (the initial synthetic qualification's rule, owner
// decision 79 answer 4; TestQualSP238InitialQualificationRefusesAContractCaller),
// no value.
func TestQualSP238ProgrammeAuthorityInstallationThroughTheDrivers(t *testing.T) {
	w := sp238InstallationNew(t)
	require.True(t, IsRegistrationDriver(ProgrammeAuthorityInstallFunctionName))
	other := sp238DriversNew(t)
	args := other.drivers.args
	without, err := NewRegistrationDrivers(args)
	require.NoError(t, err)
	args.Installation = w.owner
	drivers, err := NewRegistrationDrivers(args)
	require.NoError(t, err)
	proofs := qualRecordFrame(w.proof(0), w.proof(1))
	call := func(arguments ...[]byte) *vmcommon.ContractCallInput {
		return sp238Call(ProgrammeAuthorityInstallFunctionName, arguments...)
	}

	for label, attempt := range map[string]func() (*vmcommon.VMOutput, uint64, error){
		"a node without the installation owner": func() (*vmcommon.VMOutput, uint64, error) { return without.Drive(call(w.token, proofs), 1500) },
		"no proofs argument":                    func() (*vmcommon.VMOutput, uint64, error) { return drivers.Drive(call(w.token), 1500) },
		"an extra argument":                     func() (*vmcommon.VMOutput, uint64, error) { return drivers.Drive(call(w.token, proofs, proofs), 1500) },
		"proofs that are no frame": func() (*vmcommon.VMOutput, uint64, error) {
			return drivers.Drive(call(w.token, []byte("proofs")), 1500)
		},
		"an empty proofs argument": func() (*vmcommon.VMOutput, uint64, error) { return drivers.Drive(call(w.token, nil), 1500) },
		"the installation refuses (one proof)": func() (*vmcommon.VMOutput, uint64, error) {
			return drivers.Drive(call(w.token, qualRecordFrame(w.proof(0))), 1500)
		},
		"attached value": func() (*vmcommon.VMOutput, uint64, error) {
			input := call(w.token, proofs)
			input.CallValue = big.NewInt(1)
			return drivers.Drive(input, 1500)
		},
	} {
		w.refused(label, func() (uint64, error) {
			output, remaining, driveErr := attempt()
			require.Nil(t, output, label)
			require.ErrorIs(t, driveErr, ErrRegistrationDriver, label)
			return remaining, ErrProgrammeAuthorityInstallation
		})
	}

	output, remaining, err := drivers.Drive(call(w.token, proofs), 1500)
	require.NoError(t, err)
	require.EqualValues(t, 500, remaining)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Empty(t, output.OutputAccounts, "the installation sends nothing")
	bodies, _, _, err := w.installed()
	require.NoError(t, err)
	require.Len(t, bodies, 2)
}
