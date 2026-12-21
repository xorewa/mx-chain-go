package drwa

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

var errX15Synthetic = errors.New("synthetic C7 premise refused")

type x15SyntheticInception struct {
	*qualRequalificationHost
	reader                      *requalificationRecords
	token, hash                 []byte
	evidenceToken, evidenceHash []byte
	sourceErr, rootErr          error
}

func (f *x15SyntheticInception) IsInterfaceNil() bool {
	return f == nil
}

func (f *x15SyntheticInception) ReadInceptionEvidence(_ *HeaderTimeContext, token, hash []byte) ([]byte, []byte, error) {
	if f.sourceErr != nil {
		return nil, nil, f.sourceErr
	}
	return qualRecordFrame(token, hash), qualRecordFrame(f.evidenceToken, f.evidenceHash), nil
}

func (f *x15SyntheticInception) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {
	if f.rootErr != nil {
		return RootEffectivitySnapshot{}, f.rootErr
	}
	return RootEffectivitySnapshot{
		Token: token, Epoch: epoch, CEBHash: hash,
		Required: []RootLineage{RootRecoveryAuthority},
		Reads: []RootEffectivityRead{{Lineage: RootRecoveryAuthority,
			Current: RootAuthorityVersion{Version: 1, Hash: f.hash}, Kind: RootFenceProvenAbsent}},
	}, nil
}

func (f *x15SyntheticInception) Verify(_ *HeaderTimeContext, _, next, evidence []byte) error {
	h, err := decodeRequalificationHead(f.reader.gate.codec, next, f.token)
	if err != nil || !bytes.Equal(evidence, qualRecordFrame(h.token, h.sourceHash)) {
		return errX15Synthetic
	}
	return nil
}

type x15SyntheticRecovery struct {
	*qualRecoveryHost
	fixture     *x15SyntheticInception
	sawPrepared bool
}

func (r *x15SyntheticRecovery) Verify(_ *HeaderTimeContext, _, next, evidence []byte) error {
	f := r.fixture
	// Read the actual P07 head after its save, while P11 has yet to write.
	prepared, _, err := f.reader.read(f.token)
	r.sawPrepared = err == nil && prepared.phase == "IDLE"
	head, err := decodeRecoveryHead(f.reader.gate.codec, f.token, next)
	if err != nil || !r.sawPrepared || !bytes.Equal(evidence, qualRecordFrame(head.token, head.sourceHash)) {
		return errX15Synthetic
	}
	return nil
}

func x15SeedInception(e *sp238Entry, accounts state.AccountsAdapter, omitLastClass bool) {
	ctx := e.r.ctx
	for _, ref := range e.ceb.references[:len(e.ceb.body.authorities)] {
		for _, authority := range []*registrationApprovalAuthority{&ctx.admission, &ctx.pa} {
			if bytes.Equal(ref.Hash, authority.bodyHash) {
				material := qualRecordFrame([]byte(authorityBodyHashTag), authority.body)
				require.Equal(e.t, ref.Hash, qualA38Hash(material))
				key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
				e.put(accounts, key, material)
			}
		}
	}
	classes := sp238TestClasses()
	for index, class := range [][]byte{qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both} {
		if omitLastClass && index == 2 {
			continue
		}
		classes = append(classes, config.DRWAActionClass{Name: string(class), SubjectKind: 1, TokenAffecting: true})
	}
	slices.SortFunc(classes, func(a, b config.DRWAActionClass) int { return cmp.Compare(a.Name, b.Name) })
	raw, err := encodeActionClasses(sp238CEBCodec(e.t), classes)
	require.NoError(e.t, err)
	e.put(accounts, []byte(actionClassesKey), raw)
}

type x15SyntheticRoots struct {
	*qualR41RequalificationRoots
	RootEffectivityReader
}

func (r *x15SyntheticRoots) IsInterfaceNil() bool { return r == nil }

type x57C8ParamProbe struct {
	RootEffectivityReader
	mutate func(*RootEffectivitySnapshot)
	refuse error
}

func (p *x57C8ParamProbe) IsInterfaceNil() bool { return p == nil }

func (p *x57C8ParamProbe) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {
	if p.refuse != nil {
		return RootEffectivitySnapshot{}, p.refuse
	}
	snapshot, err := p.RootEffectivityReader.ReadVerifiedRootEffectivity(token, epoch, hash)
	if err == nil && p.mutate != nil {
		p.mutate(&snapshot)
	}
	return snapshot, err
}

func x15BindSyntheticInception(e *sp238Entry, args *ArgsActivationIngress) (*NativeSetupInception, *x15SyntheticInception, *x15SyntheticRecovery) {
	t := e.t
	w := e.r.w
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	boundary := w.candidate.writer.boundary
	codec, err := newRegistrationRecords(w.store, m, h, 4096)
	require.NoError(t, err)
	host, err := newSetupCurrentHost(codec, w.hook, args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(w.store, m, h, 4096, 64, host)
	require.NoError(t, err)
	reader, err := newCurrentLifecycleReader(current, boundary, w.hook, args.Coordinator)
	require.NoError(t, err)
	gasFixture := sp228WorldNew(t, 4, 2, 2)
	class := []byte("TEST_TOKEN_CLASS_A")
	subjects := gasFixture.subjects()
	for _, c := range [][]byte{class, qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both} {
		subjects[string(c)] = governedClassSubject{governedSubjectToken, true}
	}
	gas, err := newProtectedGovernedActionRecords(w.store, boundary, m, h, 4096, e.r.ctx.network,
		args.Total, args.Ordinary, args.Protected, gasFixture.owner, w.hook, subjects,
		protectedAdmissionPolicy{classes: [][]byte{qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both},
			scopes: gasFixture, reader: gasFixture, limits: gasFixture.limits(), retainedBytes: gasFixture.share})
	require.NoError(t, err)
	facts := &qualRequalificationHost{plane: "NORMAL"}
	supplier := &x15SyntheticInception{qualRequalificationHost: facts, token: e.token, hash: e.ceb.hash, evidenceToken: e.token, evidenceHash: e.ceb.hash}
	roots := &x15SyntheticRoots{&qualR41RequalificationRoots{qualRequalificationHost: facts}, supplier}
	owner, err := newNativeRequalificationRecords(reader, gas, class, args.Host, supplier, facts, facts, roots)
	require.NoError(t, err)
	supplier.reader = owner
	recovery := &x15SyntheticRecovery{qualRecoveryHost: &qualRecoveryHost{}, fixture: supplier}
	_, err = newProgrammeRecoveryRecords(owner, recovery, qualRecoveryClasses, qualRecoveryPurposes)
	require.NoError(t, err)
	fence, err := NewSetupCurrentFenceVerifier(owner, 4, 64)
	require.NoError(t, err)
	seal := &LifecycleSealOrigin{args: ArgsLifecycleSealOrigin{Dependencies: owner.gate}}
	setup := &SetupOperations{args: ArgsSetupOperations{Registration: args.Registration,
		Origin: &SetupOrigin{args: ArgsSetupOrigin{Seal: seal}, codec: codec}}, nativeOpenOwnersRequired: true}
	require.NoError(t, setup.SetOpenFenceVerifier(fence))
	inception, err := NewNativeSetupInception(setup, supplier)
	require.NoError(t, err)
	return inception, supplier, recovery
}

// Synthetic-only certificates, resource policies and rooted observations.
// The original activation, both record writers and their one rollback are native.
func TestQualX15C7SyntheticActivationInception(t *testing.T) {
	for _, tc := range []struct {
		name          string
		cause         error
		afterPrepared bool
	}{
		{name: "paired"},
		{name: "wrong_token", cause: errX15Synthetic, afterPrepared: true},
		{name: "wrong_CEB", cause: errX15Synthetic, afterPrepared: true},
		{name: "ownership", cause: ErrSetupOpenFence},
		{name: "native_ownership", cause: ErrSetupOpenFence},
		{name: "foreign_lease_boundary", cause: ErrSetupOpenFence},
		{name: "withdrawn_fixed_boundary_fence", cause: ErrSetupOpenFence},
		{name: "lease_supplier_error", cause: errX15Synthetic},
		{name: "lease_supplier_missing_evidence", cause: ErrSetupOpenFence},
		{name: "GAS_owner", cause: ErrSetupOpenFence},
		{name: "GAS_domain", cause: ErrSetupOpenFence},
		{name: "GAS_counter", cause: errGovernedActionRecord},
		{name: "GAS_class", cause: errGovernedActionRecord},
		{name: "root_check", cause: ErrSetupOpenFence},
		{name: "root_effectivity", cause: ErrSetupOpenFence, afterPrepared: true},
		{name: "source", cause: errX15Synthetic},
		{name: "P07_reservation", cause: errRequalification},
		{name: "P11_reservation", cause: errProgrammeRecovery, afterPrepared: true},
		{name: "P11_save", cause: errX15Synthetic, afterPrepared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *x15SyntheticInception
			var inception *NativeSetupInception
			var recovery *x15SyntheticRecovery
			var entryErr error
			failedSave := false
			entry := sp238EntryNew(t, &sp238Entry{
				seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
					x15SeedInception(e, accounts, tc.name == "GAS_counter")
				},
				entryArgs: func(e *sp238Entry, args *ArgsActivationIngress) {
					args.RequireNativeInception = true
					inception, s, recovery = x15BindSyntheticInception(e, args)
					switch tc.name {
					case "paired":
						setup := inception.setup
						_, err := NewNativeSetupInception(nil, s)
						require.ErrorIs(t, err, ErrSetupOpenFence)
						_, err = NewNativeSetupInception(setup, nil)
						require.ErrorIs(t, err, ErrSetupOpenFence)
						detached := *setup
						detached.fences = nil
						_, err = NewNativeSetupInception(&detached, s)
						require.ErrorIs(t, err, ErrSetupOpenFence)
						invalid := *args
						invalid.Inception = &NativeSetupInception{}
						_, err = NewActivationIngress(invalid)
						require.ErrorIs(t, err, ErrActivationIngress)
						_, err = NewLeaseNativeSetupInception(setup, nil)
						require.ErrorIs(t, err, ErrSetupOpenFence)
						fence := setup.fences.(*SetupCurrentFenceVerifier)
						detached.nativeOpenOwnersRequired = false
						_, err = NewLeaseNativeSetupInception(&detached, inception.owner)
						require.ErrorIs(t, err, ErrSetupOpenFence)
						setup.fences = nil
						inception, err = NewLeaseNativeSetupInception(setup, func(boundary *RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
							require.Same(t, e.r.w.candidate.writer.boundary, boundary)
							return fence, s, nil
						})
						require.NoError(t, err)
					case "withdrawn_fixed_boundary_fence":
						inception.setup.fences = nil
					case "foreign_lease_boundary":
						other, err := NewRollbackContainment(e.r.w.store)
						require.NoError(t, err)
						s.reader.current.boundary = other
						s.reader.gas.boundary = other
					case "lease_supplier_error":
						inception.owner = func(*RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
							return nil, nil, errX15Synthetic
						}
					case "lease_supplier_missing_evidence":
						fence := inception.setup.fences.(*SetupCurrentFenceVerifier)
						inception.owner = func(*RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
							return fence, (*x15SyntheticInception)(nil), nil
						}
					case "wrong_token":
						s.evidenceToken = []byte("OTHER-abcdef")
					case "wrong_CEB":
						s.evidenceHash = bytes.Repeat([]byte{0xf7}, len(s.hash))
					case "ownership":
						s.reader.recovery.requal = nil
					case "native_ownership":
						s.reader.host = s.qualRequalificationHost
					case "GAS_owner":
						s.reader.gas = nil
					case "GAS_domain":
						s.reader.gas.domain = []byte("synthetic-foreign-domain")
					case "GAS_class":
						delete(s.reader.gas.subjects, string(s.reader.class))
					case "root_check":
						inception.setup.fences.(*SetupCurrentFenceVerifier).rootCheck = nil
					case "root_effectivity":
						s.rootErr = errX15Synthetic
					case "source":
						s.sourceErr = errX15Synthetic
					case "P07_reservation":
						s.reserveFail = true
					case "P11_reservation":
						recovery.reserveFail = true
					case "P11_save":
						key, err := s.reader.recovery.key(e.token)
						require.NoError(t, err)
						e.r.w.store.afterSave = func(account vmcommon.AccountHandler) error {
							user, ok := account.(state.UserAccountHandler)
							if ok {
								raw, _, err := user.RetrieveValue(key)
								require.NoError(t, err)
								if len(raw) > 0 {
									failedSave = true
									return errX15Synthetic
								}
							}
							return nil
						}
					}
				},
			})
			ops := entry.r.w.candidate.operations.run
			activation, err := NewActivationIngress(entry.args)
			require.NoError(t, err)
			_, err = activation.Operation()(LeaseOperationCall{})
			require.ErrorIs(t, err, ErrNativeC7Binding)
			require.ErrorIs(t, activation.BindNativeInception(nil), ErrNativeC7Binding)
			require.NoError(t, activation.BindNativeInception(inception))
			require.ErrorIs(t, activation.BindNativeInception(inception), ErrNativeC7Binding)
			original := activation.Operation()
			ops[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
				out, err := original(call)
				entryErr = err
				return out, err
			}
			token := entry.token
			p07, err := requalificationRecordKey(s.reader.gate.codec, token)
			require.NoError(t, err)
			p11, err := recoveryRecordKey(s.reader.gate.codec, token)
			require.NoError(t, err)
			high, _, err := s.reader.epochKeys(token, 1)
			require.NoError(t, err)
			effect, err := entry.args.Replication.activationEffect(token, entry.ceb.hash)
			require.NoError(t, err)
			shard := &SetupShard{
				args:  ArgsSetupShard{Accounts: entry.r.w.store, Dependencies: s.reader.gate},
				codec: s.reader.gate.codec,
			}
			require.ErrorIs(t, shard.BindC7RootEffectivity(nil), ErrNativeC7Binding)
			require.NoError(t, shard.BindC7RootEffectivity(s))
			require.ErrorIs(t, shard.BindC7RootEffectivity(s), ErrNativeC7Binding)
			require.ErrorIs(t, shard.verifyC7LocalInception(token, 1, entry.ceb.hash), ErrNativeC7Binding)
			code, runErr := entry.r.run()
			if tc.cause == nil {
				require.NoError(t, shard.verifyC7LocalInception(token, 1, entry.ceb.hash))
				require.ErrorIs(t, shard.verifyC7LocalInception(token, 1, bytes.Repeat([]byte{0xab}, len(entry.ceb.hash))), ErrNativeC7Binding)
				s.rootErr = errX15Synthetic
				require.Error(t, shard.verifyC7LocalInception(token, 1, entry.ceb.hash))
				s.rootErr = nil
			}
			_, _, _, funding, err := entry.args.Replication.funding.load(ActivationStateCarrierClass, effect)
			require.NoError(t, err)
			require.Equal(t, tc.afterPrepared || tc.cause == nil, recovery.sawPrepared, "entry error %v", entryErr)
			require.Equal(t, tc.name == "P11_save", failedSave)
			if tc.cause != nil {
				require.ErrorIs(t, entryErr, tc.cause)
				require.NotEqual(t, vmcommon.Ok, code)
				require.Empty(t, funding)
				for _, key := range [][]byte{p07, p11, high,
					append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...),
					append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, qualA38U64(1))...),
					append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...),
				} {
					require.Empty(t, entry.value(key))
				}
				require.Equal(t, "PENDING", string(qualA38Split(entry.value(entry.phaseKey))[1]))
				require.Equal(t, "BootstrapDeny", string(qualA38Split(entry.value(append([]byte(registrationActivationPrefix), token...)))[2]))
				require.Empty(t, entry.r.w.results())
				return
			}
			require.NoError(t, runErr)
			require.NoError(t, entryErr)
			require.Equal(t, vmcommon.Ok, code)
			require.NotEmpty(t, funding)
			readRoot, rootErr := entry.r.w.store.RootHash()
			require.NoError(t, rootErr)
			readRoot = bytes.Clone(readRoot)
			readJournal := entry.r.w.store.JournalLen()
			unchanged := func() {
				currentRoot, e := entry.r.w.store.RootHash()
				require.NoError(t, e)
				require.Equal(t, readRoot, currentRoot)
				require.Equal(t, readJournal, entry.r.w.store.JournalLen())
			}
			// SYNTHETIC — localnet/in-process only; this does not satisfy
			// any authentic-source requirement (entry 296).
			heads, readErr := inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.NoError(t, readErr)
			pa := entry.r.ctx.pa
			roster, readErr := inception.ReadNativeC7CurrentRoster(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
				pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.NoError(t, readErr)
			require.Equal(t, 2, roster.AuthorityCount)
			require.Equal(t, uint32(0), roster.MemberIndex)
			require.Equal(t, pa.bodyHash, roster.SetHash)
			phase, readErr := inception.ReadNativeC7CurrentPhase(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, entry.r.w.hook,
				token, entry.r.ctx.intentID, entry.ceb.hash, pa.role, pa.setID,
				binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.NoError(t, readErr)
			require.Equal(t, token, phase.Token)
			require.Equal(t, entry.r.ctx.intentID, phase.IntentID)
			require.Equal(t, entry.ceb.hash, phase.CEBHash)
			require.Equal(t, pa.role, phase.Role)
			require.Equal(t, uint32(0), phase.MemberIndex)
			require.NotEmpty(t, phase.HeaderHash)
			require.NotZero(t, phase.HeaderTime)
			// Round 57: every read of this node's state keeps its class.
			qualR57EveryPositionNodeLocal(t, entry.r.w.store.qualNativeStore, func() error {
				store := entry.r.w.store
				_, e := inception.ReadNativeC7CurrentHeads(entry.r.w.candidate.writer.boundary, store, token, entry.ceb.hash)
				return e
			}, "C7 current heads")
			qualR57EveryPositionNodeLocal(t, entry.r.w.store.qualNativeStore, func() error {
				store := entry.r.w.store
				_, e := inception.ReadNativeC7CurrentRoster(entry.r.w.candidate.writer.boundary, store, token, entry.ceb.hash,
					pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
				return e
			}, "C7 current roster")
			qualR57EveryPositionNodeLocal(t, entry.r.w.store.qualNativeStore, func() error {
				store := entry.r.w.store
				_, e := inception.ReadNativeC7CurrentPhase(entry.r.w.candidate.writer.boundary, store, entry.r.w.hook,
					token, entry.r.ctx.intentID, entry.ceb.hash, pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
				return e
			}, "C7 current phase")
			for _, unavailable := range []*claudeCovHeaderSource{
				{HeaderTimeSource: entry.r.w.hook, err: ErrUnavailableHeaderTime},
				{HeaderTimeSource: entry.r.w.hook, header: &HeaderTimeContext{}},
			} {
				_, e := inception.ReadNativeC7CurrentPhase(entry.r.w.candidate.writer.boundary,
					entry.r.w.store, unavailable, token, entry.r.ctx.intentID, entry.ceb.hash,
					pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
				require.ErrorIs(t, e, ErrNativeC7Binding)
				unchanged()
			}
			_, readErr = inception.ReadNativeC7CurrentPhase(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, entry.r.w.hook,
				token, bytes.Repeat([]byte{0xf7}, len(entry.r.ctx.intentID)), entry.ceb.hash,
				pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
			requireR57Deterministic(t, readErr, ErrNativeC7Binding)
			for _, hostile := range []struct {
				name                               string
				token, intent, ceb, role, set, key []byte
			}{
				{"foreign token", []byte("OTHER-abcdef"), entry.r.ctx.intentID, entry.ceb.hash, pa.role, pa.setID, pa.members[0]},
				{"foreign CEB", token, entry.r.ctx.intentID, bytes.Repeat([]byte{0xf8}, len(entry.ceb.hash)), pa.role, pa.setID, pa.members[0]},
				{"foreign role", token, entry.r.ctx.intentID, entry.ceb.hash, []byte("foreign"), pa.setID, pa.members[0]},
				{"foreign set", token, entry.r.ctx.intentID, entry.ceb.hash, pa.role, []byte("foreign"), pa.members[0]},
				{"foreign member", token, entry.r.ctx.intentID, entry.ceb.hash, pa.role, pa.setID, bytes.Repeat([]byte{0xf9}, 32)},
			} {
				t.Run(hostile.name, func(t *testing.T) {
					_, e := inception.ReadNativeC7CurrentPhase(entry.r.w.candidate.writer.boundary,
						entry.r.w.store, entry.r.w.hook, hostile.token, hostile.intent, hostile.ceb,
						hostile.role, hostile.set, binary.BigEndian.Uint64(pa.version), hostile.key)
					require.ErrorIs(t, e, ErrNativeC7Binding)
					unchanged()
				})
			}
			_, readErr = inception.ReadNativeC7CurrentPhase(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, nil,
				token, entry.r.ctx.intentID, entry.ceb.hash, pa.role, pa.setID,
				binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			unchanged()
			// SYNTHETIC TEST-ONLY: a complete current CEB still needs its
			// protected set record, compatible local bounds, and the named key.
			readRoster := func(member []byte) error {
				before, rootErr := entry.r.w.store.RootHash()
				require.NoError(t, rootErr)
				journal := entry.r.w.store.JournalLen()
				_, readErr := inception.ReadNativeC7CurrentRoster(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
					pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), member)
				after, rootErr := entry.r.w.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, before, after)
				require.Equal(t, journal, entry.r.w.store.JournalLen())
				return readErr
			}
			foreignMember := bytes.Clone(pa.members[0])
			foreignMember[0] ^= 1
			require.ErrorIs(t, readRoster(foreignMember), ErrNativeC7Binding,
				"a current set does not appoint an unlisted member")
			registration := inception.setup.args.Registration
			selectedBound := registration.args.RecordBytes
			registration.args.RecordBytes = inception.setup.args.Origin.codec.maxBytes + 1
			_, _, _, boundErr := InstalledProgrammeAuthoritySets(entry.r.w.store, registration.args.Marshaller,
				registration.args.Hasher, registration.args.RecordBytes, registration.args.FieldBytes,
				registration.args.RoleBytes, registration.args.MaxMembers, token)
			require.NoError(t, boundErr, "the installed set itself remains readable before local bound verification")
			require.ErrorIs(t, readRoster(pa.members[0]), ErrNativeC7Binding,
				"the selected set bounds must fit the local original codec")
			registration.args.RecordBytes = selectedBound
			_, readErr = (&NativeSetupInception{}).ReadNativeC7CurrentRoster(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
				pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			_, readErr = inception.ReadNativeC7CurrentRoster(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
				pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), bytes.Repeat([]byte{0x55}, 32))
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			for _, selection := range []struct {
				role, setID, key []byte
				version          uint64
			}{
				{[]byte("SYNTHETIC-wrong-role"), pa.setID, pa.members[0], binary.BigEndian.Uint64(pa.version)},
				{pa.role, []byte("SYNTHETIC-wrong-set"), pa.members[0], binary.BigEndian.Uint64(pa.version)},
				{pa.role, pa.setID, pa.members[0], binary.BigEndian.Uint64(pa.version) + 1},
				{pa.role, pa.setID, nil, binary.BigEndian.Uint64(pa.version)},
			} {
				_, readErr = inception.ReadNativeC7CurrentRoster(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
					selection.role, selection.setID, selection.version, selection.key)
				require.ErrorIs(t, readErr, ErrNativeC7Binding)
			}
			_, readErr = inception.ReadNativeC7CurrentRoster(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token,
				bytes.Repeat([]byte{0x55}, len(entry.ceb.hash)), pa.role, pa.setID,
				binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			_, readErr = inception.ReadNativeC7CurrentHeadsWithC8(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, s, token,
				bytes.Repeat([]byte{0x55}, len(entry.ceb.hash)))
			require.ErrorIs(t, readErr, ErrNativeC7Binding,
				"a C8 source cannot bless a C7 read bound to another current CEB")
			c8Heads, readErr := inception.ReadNativeC7CurrentHeadsWithC8(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, s, token, entry.ceb.hash)
			require.NoError(t, readErr)
			require.Equal(t, heads.CEBBody, c8Heads.CEBBody)
			if tc.name == "paired" {
				rootReader, rootSource, rootDone := x57C7NativeC8Initial(t, token, entry.ceb.hash)
				defer rootDone()
				nativeHeads, nativeErr := inception.ReadNativeC7CurrentHeadsWithC8(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, rootReader, token, entry.ceb.hash)
				require.NoError(t, nativeErr)
				require.Equal(t, heads.CEBBody, nativeHeads.CEBBody)
				rootSource.hash = bytes.Repeat([]byte{0x11}, len(entry.ceb.hash))
				_, nativeErr = inception.ReadNativeC7CurrentHeadsWithC8(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, rootReader, token, entry.ceb.hash)
				require.ErrorIs(t, nativeErr, ErrNativeC7Binding)
				rootSource.hash = bytes.Clone(entry.ceb.hash)
				rootSource.token = []byte("SYNTHETIC-foreign-token")
				_, nativeErr = inception.ReadNativeC7CurrentHeadsWithC8(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, rootReader, token, entry.ceb.hash)
				require.ErrorIs(t, nativeErr, ErrNativeC7Binding)
				rootSource.token = bytes.Clone(token)
				selected := rootSource.selected[RootRecoveryAuthority]
				selected.versionKey = bytes.Clone(selected.versionKey)
				selected.versionKey[len(selected.versionKey)-1] ^= 1
				rootSource.selected[RootRecoveryAuthority] = selected
				_, nativeErr = inception.ReadNativeC7CurrentHeadsWithC8(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, rootReader, token, entry.ceb.hash)
				require.ErrorIs(t, nativeErr, ErrNativeC7Binding)
			}
			_, readErr = inception.ReadNativeC7CurrentHeadsWithC8(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, nil, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			for _, probe := range []*x57C8ParamProbe{
				{RootEffectivityReader: s, refuse: errX15Synthetic},
				{RootEffectivityReader: s, mutate: func(snapshot *RootEffectivitySnapshot) {
					snapshot.CEBHash = []byte("SYNTHETIC-stale-CEB")
				}},
				{RootEffectivityReader: s, mutate: func(snapshot *RootEffectivitySnapshot) {
					snapshot.Required = nil
				}},
				{RootEffectivityReader: s, mutate: func(snapshot *RootEffectivitySnapshot) {
					snapshot.Reads[0].Kind = RootFenceTransition
				}},
			} {
				_, readErr = inception.ReadNativeC7CurrentHeadsWithC8(
					entry.r.w.candidate.writer.boundary, entry.r.w.store, probe, token, entry.ceb.hash)
				require.ErrorIs(t, readErr, ErrNativeC7Binding)
			}
			require.Equal(t, token, heads.Token)
			require.Equal(t, entry.ceb.hash, heads.CEBHash)
			require.NotEmpty(t, heads.CEBBody)
			require.NotEmpty(t, heads.PreparedRaw)
			require.NotEmpty(t, heads.RecoveryRaw)
			require.NotEmpty(t, heads.GASRaw)
			require.NotEmpty(t, heads.RootLineages)
			require.Equal(t, entry.ceb.raw, heads.CEBBody)
			heads.CEBBody[0] ^= 1
			heads.RootLineages[0][0] ^= 1
			fresh, readErr := inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.NoError(t, readErr)
			require.Equal(t, entry.ceb.raw, fresh.CEBBody)
			require.NotEqual(t, heads.RootLineages, fresh.RootLineages)
			unchanged()
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, []byte("OTHER-abcdef"), entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, bytes.Repeat([]byte{0xf7}, len(entry.ceb.hash)))
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, nil, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			_, readErr = (&NativeSetupInception{}).ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			s.rootErr = errX15Synthetic
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			s.rootErr = nil
			priorDomain := s.reader.gas.domain
			s.reader.gas.domain = []byte("SYNTHETIC-foreign-domain")
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			s.reader.gas.domain = priorDomain
			priorHost := s.reader.host
			s.reader.host = s.qualRequalificationHost
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			s.reader.host = priorHost
			priorOwner := inception.owner
			inception.owner = func(*RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
				return nil, nil, errX15Synthetic
			}
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			inception.owner = priorOwner
			unchanged()
			tokenKey := append([]byte(programmeAuthorityTokenPrefix), token...)
			installedToken := bytes.Clone(entry.value(tokenKey))
			entry.put(entry.r.w.store, tokenKey, nil)
			require.ErrorIs(t, readRoster(pa.members[0]), ErrNativeC7Binding,
				"the current CEB cannot replace the protected authority installation")
			entry.put(entry.r.w.store, tokenKey, installedToken)
			setKey := append([]byte(programmeAuthoritySetPrefix), pa.bodyHash...)
			setRaw := bytes.Clone(entry.value(setKey))
			entry.put(entry.r.w.store, setKey, []byte("SYNTHETIC-corrupt-installed-set"))
			_, readErr = inception.ReadNativeC7CurrentRoster(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash,
				pa.role, pa.setID, binary.BigEndian.Uint64(pa.version), pa.members[0])
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
			entry.put(entry.r.w.store, setKey, setRaw)
			one, err := decodeRequalificationHead(s.reader.gate.codec, entry.value(p07), token)
			require.NoError(t, err)
			two, err := decodeRecoveryHead(s.reader.gate.codec, token, entry.value(p11))
			require.NoError(t, err)
			require.Equal(t, token, one.token)
			require.Equal(t, token, two.token)
			require.Equal(t, "IDLE", one.phase)
			require.Equal(t, "IDLE", two.phase)
			require.Equal(t, "SETUP", one.sourceLRC)
			require.Equal(t, "SETUP", two.sourceLRC)
			require.Equal(t, uint64(1), one.sourceEpoch)
			require.Equal(t, uint64(1), two.sourceEpoch)
			require.Equal(t, entry.ceb.hash, one.sourceHash)
			require.Equal(t, entry.ceb.hash, two.sourceHash)
			require.Equal(t, qualA38U64(1), entry.value(high))
			// Exercise the linked GAS read after the native activation has
			// committed, then corrupt only this synthetic fixture's inputs.
			require.NoError(t, s.reader.verifyInceptionGAS(token))
			require.ErrorIs(t, s.reader.verifyInceptionGAS(nil), errGovernedActionRecord)
			gas := s.reader.gas
			originalClass := s.reader.class
			subject, err := gas.governedSubject(governedSubjectToken, token)
			require.NoError(t, err)
			oversizedClass := bytes.Repeat([]byte{'x'}, gas.codec.maxBytes)
			gas.subjects[string(oversizedClass)] = governedClassSubject{governedSubjectToken, true}
			_, keyErr := gas.key("nonce", gas.domain, subject, oversizedClass)
			require.Error(t, keyErr)
			s.reader.class = oversizedClass
			require.ErrorIs(t, s.reader.verifyInceptionGAS(token), keyErr)
			s.reader.class = originalClass
			nonceKey, err := gas.key("nonce", gas.domain, subject, originalClass)
			require.NoError(t, err)
			nonceRaw := bytes.Clone(entry.value(nonceKey))
			entry.put(entry.r.w.store, nonceKey, bytes.Repeat([]byte{'x'}, gas.codec.maxBytes+1))
			require.ErrorIs(t, s.reader.verifyInceptionGAS(token), errGovernedActionRecord)
			entry.put(entry.r.w.store, nonceKey, nonceRaw)
			require.NoError(t, s.reader.verifyInceptionGAS(token))
			activeKey, err := gas.key("active", gas.domain, token)
			require.NoError(t, err)
			activeRaw := bytes.Clone(entry.value(activeKey))
			live, err := gas.aggregate([]governedActionMember{{
				id: bytes.Repeat([]byte{0x42}, gas.codec.hasher.Size()), protected: true,
			}})
			require.NoError(t, err)
			entry.put(entry.r.w.store, activeKey, live)
			require.ErrorIs(t, s.reader.verifyInceptionGAS(token), errGovernedActionRecord)
			entry.put(entry.r.w.store, activeKey, activeRaw)
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.NoError(t, readErr)
			entry.put(entry.r.w.store, p11, []byte("SYNTHETIC-corrupt-P11"))
			_, readErr = inception.ReadNativeC7CurrentHeads(
				entry.r.w.candidate.writer.boundary, entry.r.w.store, token, entry.ceb.hash)
			require.ErrorIs(t, readErr, ErrNativeC7Binding)
		})
	}
}
