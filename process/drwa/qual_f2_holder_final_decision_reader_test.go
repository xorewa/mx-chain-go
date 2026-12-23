package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Qualification-only availability fault at an existing native read boundary.
// All ordinary reads and state roots still come from the actual account DB.
type f2HolderReadFault struct {
	state.AccountsAdapter
	key       []byte
	remaining int
	err       error
}

type f2HolderReadFaultAccount struct {
	state.UserAccountHandler
	parent *f2HolderReadFault
}

func (f *f2HolderReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := f.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &f2HolderReadFaultAccount{UserAccountHandler: account.(state.UserAccountHandler), parent: f}, nil
}

func (a *f2HolderReadFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	f := a.parent
	if bytes.Equal(key, f.key) {
		f.remaining--
		if f.remaining == 0 {
			return nil, 0, f.err
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

// Qualification-only owner: the existing SP2-22 fixture exercises native
// staging and promotion; this class supplies explicitly synthetic independent
// profile/authority/version facts. Neither the proof oracle nor these facts
// assert admission of a live programme or actual clearance.
type f2FinalReadFixtureClass struct {
	sp222Class
	states     map[string]holderFinalReadState
	profiles   map[string]holderFinalProfileState
	err        error
	profileErr error
}

func (c *f2FinalReadFixtureClass) IsInterfaceNil() bool { return c == nil }
func (c *f2FinalReadFixtureClass) VerifyPromotion(key []byte, version uint64, predecessor, body []byte) error {
	return c.sp222Class.Admit(key, version, predecessor, body)
}
func (c *f2FinalReadFixtureClass) CurrentHolderFinalState(_ *HeaderTimeContext, v HolderDecisionView) (holderFinalReadState, error) {
	s, ok := c.states[string(v.Key)]
	if !ok {
		return holderFinalReadState{}, ErrHolderDecisionAdmission
	}
	return s, c.err
}

func (c *f2FinalReadFixtureClass) CurrentHolderFinalProfile(_ *HeaderTimeContext, holder []byte) (holderFinalProfileState, error) {
	s, ok := c.profiles[string(holder)]
	if !ok {
		return holderFinalProfileState{}, ErrHolderDecisionAdmission
	}
	return s, c.profileErr
}

func TestQualF2NativeFinalDecisionReader(t *testing.T) {
	n := newSP222Node(t, 0, true)
	n.store = qualRegistrationStore(t, 0) // existing fixture with a native system-account data trie
	owner := &f2FinalReadFixtureClass{sp222Class: sp222Class{gas: 7}, states: make(map[string]holderFinalReadState), profiles: make(map[string]holderFinalProfileState)}
	token, holder := []byte(sp238SToken), sp241SHolder(t, 0)
	coord := sp238SCoordinator(t, 0)
	recipient := bytes.Clone(holder)
	recipient[0]++
	require.NotEqual(t, holder, recipient)
	require.Equal(t, uint32(0), coord.ComputeId(recipient))
	// The native store, not the fixture class, establishes the account B3 fact.
	for _, address := range [][]byte{holder, recipient} {
		account, err := n.store.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, n.store.SaveAccount(account))
	}
	// The roles in this CEB are explicit fixture references, not a
	// programme-selection or native authority enrollment decision.
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		for _, role := range []string{scopedCDA, scopedFCA} {
			b.authorities = append(b.authorities, cebAuthority{purpose: []byte(role), setID: []byte("fixture-" + role),
				version: 1, hash: sp226Hash([]byte("synthetic material of " + role))})
		}
	})
	classAuthority := func(class HolderDecisionClass) cebAuthority {
		role := scopedCDA
		if class == HolderFinancialCrimeDecision {
			role = scopedFCA
		}
		for _, a := range ceb.body.authorities {
			if string(a.purpose) == role {
				return a
			}
		}
		t.Fatal("fixture authority missing")
		return cebAuthority{}
	}
	classes := []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision}
	var activationErr error // labelled fixture configuration control only
	bindClasses := func(n *sp222Node, gate *LocalDependencyGate, classes map[string]FinalityRecordClass) (*HolderDecisionAdmission, *qualUnboundHeaderTime) {
		t.Helper()
		args := n.imp.args
		args.Accounts = n.store
		args.Classes = classes
		args.Activation = func(uint32, uint64) error { return activationErr } // labelled synthetic evaluated-block fixture only
		var err error
		n.imp, err = NewFinalityImport(args)
		require.NoError(t, err)
		a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: args.Marshaller,
			Hasher: args.Hasher, Coordinator: coord, RecordBytes: args.MaxRecordBytes, Dependencies: gate, Setup: &SetupShard{}})
		require.NoError(t, err)
		clock, flags := qualHeaderTimeOwnerAndFlags(t)
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
		require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, n.store)))
		require.ErrorIs(t, a.BindLocalFinality(nil), ErrHolderDecisionAdmission)
		require.NoError(t, a.BindLocalFinality(n.imp))
		require.ErrorIs(t, a.BindLocalFinality(n.imp), ErrHolderDecisionAdmission)
		return a, clock
	}
	bind := func(n *sp222Node, gate *LocalDependencyGate) (*HolderDecisionAdmission, *qualUnboundHeaderTime) {
		return bindClasses(n, gate, map[string]FinalityRecordClass{HolderDecisionKeyPrefix: owner, holderProfileKeyPrefix: owner})
	}
	gate := sp238Gate(t, n.store)
	ceb.install(t, gate, -1)
	_, err := n.store.Commit()
	require.NoError(t, err)
	a, clock := bind(n, gate)
	start := func(header data.HeaderHandler, timestamp uint64) *HeaderTimeContext {
		t.Helper()
		require.NoError(t, header.SetTimeStamp(timestamp))
		require.NoError(t, n.begin(header))
		ctx, err := clock.Begin(header)
		require.NoError(t, err)
		require.ErrorIs(t, a.verifyCurrentNativeHolderClearance(ctx, token, holder, 1, ceb.hash), ErrHolderDecisionAdmission)
		return ctx
	}
	read := func(ctx *HeaderTimeContext, class HolderDecisionClass, epoch uint64) (holderDecisionRecord, error) {
		t.Helper()
		root, journal := qualSP224State(t, n.store)
		d, err := a.readCurrentFinalDecision(n.imp, ctx, class, token, holder, epoch)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		return d, err
	}
	stage := func(header data.HeaderHandler, version uint64, positive bool) {
		t.Helper()
		for _, address := range [][]byte{holder, recipient} {
			if version == 1 {
				// The independent qualification fixture stages the selected profile
				// envelope first in the same native origin as its first decision.
				codec, err := newHolderRecordCodec(a.codec, 2048)
				require.NoError(t, err)
				key, err := codec.profileKey(address)
				require.NoError(t, err)
				body, err := codec.profileBody(0)
				require.NoError(t, err)
				origin := n.hash(header)
				encoded, err := a.heads.encode(pendingFinalCandidate{key: key, version: 1, body: body, origin: origin})
				require.NoError(t, err)
				require.NoError(t, n.imp.Stage(key, 1, nil, body, func(uint64) error { return nil }))
				owner.profiles[string(address)] = holderFinalProfileState{origin: origin, commitment: sp226Hash(encoded)}
			}
			for _, class := range classes {
				key, err := HolderDecisionKey(class, token, address)
				require.NoError(t, err)
				_, pred, err := n.imp.Final(key)
				require.NoError(t, err)
				authority := classAuthority(class)
				flag := byte(0)
				if positive {
					flag = 1
				}
				fields := [][]byte{token, address, qualA38U64(1), qualA38U64(version), qualA38U64(0)}
				if class == HolderEligibilityDecision {
					fields = append(fields, []byte{flag}, []byte{flag}, []byte{flag}, []byte{0}, []byte{0}, qualA38U64(10), qualA38U64(200))
				} else {
					fields = append(fields, []byte{flag}, qualA38U64(200))
				}
				fields = append(fields, sp226Hash([]byte("inert case label")), qualA38U64(authority.version))
				body, err := a.codec.frame(fields...)
				require.NoError(t, err)
				origin := n.hash(header)
				encoded, err := a.heads.encode(pendingFinalCandidate{key: key, version: version, predecessor: pred, body: body, origin: origin})
				require.NoError(t, err)
				require.NoError(t, n.imp.Stage(key, version, pred, body, func(uint64) error { return nil }))
				owner.states[string(key)] = holderFinalReadState{version: version, controlEpoch: 0, authority: authority,
					origin: origin, commitment: sp226Hash(encoded), fieldBytes: 2048, role: string(authority.purpose), sourceMustRemainEligible: new(bool)}
			}
		}
	}

	origin := n.next(false)
	ctx := start(origin, 20)
	for _, class := range classes {
		_, err := read(ctx, class, 1)
		require.Error(t, err, "no final head")
	}
	stage(origin, 1, true)
	for _, class := range classes {
		_, err := read(ctx, class, 1)
		require.Error(t, err, "pending-only cannot supply a decision")
	}
	clock.End(ctx)
	n.commit(origin)
	carry := n.run(n.next(true))
	m := n.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{origin})
	n.run(n.next(false, m))
	n.run(n.next(false, n.meta(nil, nil)))
	b := n.next(false, n.meta(nil, nil))
	ctx = start(b, 100)
	// A current native final slot is insufficient if activation is unavailable.
	activationErr = errors.New("fixture activation unavailable")
	_, err = read(ctx, HolderEligibilityDecision, 1)
	require.ErrorIs(t, err, activationErr)
	activationErr = nil
	// Joining the native owner is permanent; a differently constructed
	// importer over the same native account store cannot act for it.
	anotherOwner, err := NewFinalityImport(n.imp.args)
	require.NoError(t, err)
	_, err = a.readCurrentFinalDecision(anotherOwner, ctx, HolderEligibilityDecision, token, holder, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	factors := &nativeHolderFinalFactors{admission: a}
	readHeads := func(address []byte) directHolderHeads {
		e, _, err := a.ReadLocalFinalHolderHead(HolderEligibilityDecision, token, address)
		require.NoError(t, err)
		c, _, err := a.ReadLocalFinalHolderHead(HolderFinancialCrimeDecision, token, address)
		require.NoError(t, err)
		return directHolderHeads{e, c}
	}
	binding := positionTransferBinding{token: token, epoch: 1, cebHash: ceb.hash}
	sh, dh := readHeads(holder), readHeads(recipient)
	obs, err := factors.CurrentDirectHolderFactors(ctx, binding, holder, recipient, sh, dh)
	require.NoError(t, err)
	require.NoError(t, checkGatedDirectHolderPair(obs.source, obs.destination, 100, obs.sourceMustRemainEligible,
		obs.sourceEligibility, obs.destinationEligibility, obs.sourceCrime, obs.destinationCrime))
	marked, epoch, e, c, err := factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.NoError(t, err)
	require.True(t, marked)
	require.Zero(t, epoch)
	require.True(t, e.canonicalFinal)
	require.True(t, c.canonicalFinal)
	require.False(t, factors.IsInterfaceNil())
	// A transient local account read error must remain an error, not an
	// absent decision or valid factor. No payload/state is changed by these
	// ordinary unavailability controls.
	decisionKey, err := HolderDecisionKey(HolderEligibilityDecision, token, holder)
	require.NoError(t, err)
	finalKey, err := a.heads.key("final", decisionKey)
	require.NoError(t, err)
	cebIdentity, err := a.codec.frame(token, qualA38U64(1))
	require.NoError(t, err)
	cebBodyKey := append([]byte(currentLocalBodyPrefix), cebIdentity...)
	for _, key := range [][]byte{finalKey, cebBodyKey} {
		original := n.store.AccountsAdapter
		fault := &f2HolderReadFault{AccountsAdapter: original, key: key, remaining: 2, err: errors.New("fixture native read temporarily unavailable")}
		n.store.AccountsAdapter = fault
		_, gotErr := read(ctx, HolderEligibilityDecision, 1)
		n.store.AccountsAdapter = original
		require.Zero(t, fault.remaining)
		require.ErrorIs(t, gotErr, fault.err)
	}
	// Repeat availability checks at each real successive read of these
	// native keys, including the final re-observation. The independent
	// component owner is unchanged; only real account-data reads fail.
	holderCodec, err := newHolderRecordCodec(a.codec, 2048)
	require.NoError(t, err)
	profileLogical, err := holderCodec.profileKey(holder)
	require.NoError(t, err)
	profilePhysical, err := a.heads.key("final", profileLogical)
	require.NoError(t, err)
	for _, item := range []struct {
		name string
		key  []byte
	}{
		{"decision", finalKey},
		{"profile", profilePhysical},
		{"dependency-body", cebBodyKey},
	} {
		t.Run("sequential native read unavailable "+item.name, func(t *testing.T) {
			failures := 0
			for step := 1; step <= 16; step++ {
				original := n.store.AccountsAdapter
				fault := &f2HolderReadFault{AccountsAdapter: original, key: item.key, remaining: step, err: errF2PriorUnavailable}
				n.store.AccountsAdapter = fault
				got, e := read(ctx, HolderEligibilityDecision, 1)
				n.store.AccountsAdapter = original
				if fault.remaining > 0 {
					require.NoError(t, e)
					require.True(t, got.eligibility.canonicalFinal)
					break
				}
				failures++
				require.Error(t, e)
				require.False(t, got.eligibility.canonicalFinal)
			}
			require.Positive(t, failures)
			require.Less(t, failures, 16)
		})
	}
	// Physical profile presence without its current independent owning proof
	// must not be enough, even though the fixture decision was promoted.
	profile := owner.profiles[string(recipient)]
	delete(owner.profiles, string(recipient))
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	owner.profiles[string(recipient)] = profile
	owner.profileErr = errors.New("fixture profile owner unavailable")
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.ErrorIs(t, err, owner.profileErr)
	owner.profileErr = nil
	profile.controlEpoch++
	owner.profiles[string(recipient)] = profile
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// An independent profile-control observation can disagree with the
	// retained native body even if a caller expects that same observation.
	codec, err := newHolderRecordCodec(a.codec, 2048)
	require.NoError(t, err)
	require.ErrorIs(t, n.imp.verifyCurrentFinalProfile(ctx, codec, recipient, profile.controlEpoch), ErrHolderDecisionAdmission)
	require.ErrorIs(t, n.imp.verifyCurrentFinalProfile(ctx, codec, nil, 0), ErrHolderDecisionAdmission)
	// A normal uncreated local EOA never supplies B3 or any holder fact.
	uncreated := bytes.Clone(holder)
	uncreated[0] += 2
	require.Equal(t, uint32(0), coord.ComputeId(uncreated))
	_, err = a.readCurrentFinalDecision(n.imp, ctx, HolderEligibilityDecision, token, uncreated, 1)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	profile.controlEpoch--
	owner.profiles[string(recipient)] = profile
	key, err := HolderDecisionKey(HolderEligibilityDecision, token, holder)
	require.NoError(t, err)
	validPolicy := owner.states[string(key)]
	withoutPolicy := validPolicy
	withoutPolicy.sourceMustRemainEligible = nil
	owner.states[string(key)] = withoutPolicy
	_, err = factors.CurrentDirectHolderFactors(ctx, binding, holder, recipient, sh, dh)
	require.Error(t, err)
	owner.states[string(key)] = validPolicy
	crimeKey, err := HolderDecisionKey(HolderFinancialCrimeDecision, token, recipient)
	require.NoError(t, err)
	crimeState := owner.states[string(crimeKey)]
	delete(owner.states, string(crimeKey))
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.Error(t, err)
	owner.states[string(crimeKey)] = crimeState
	_, err = factors.CurrentDirectHolderFactors(ctx, binding, holder, recipient, directHolderHeads{}, dh)
	require.Error(t, err)
	_, err = factors.CurrentDirectHolderFactors(ctx, binding, holder, sp241SHolder(t, 1), sh, dh)
	require.Error(t, err)
	_, err = factors.CurrentDirectHolderFactors(ctx, binding, sp241SHolder(t, 1), recipient, sh, dh)
	require.Error(t, err)
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 2)
	require.Error(t, err)
	var absent *nativeHolderFinalFactors
	require.True(t, absent.IsInterfaceNil())
	_, _, _, _, err = absent.CurrentDestinationHolderFactors(token, recipient, 1)
	require.Error(t, err)
	_, err = absent.CurrentDirectHolderFactors(ctx, binding, holder, recipient, sh, dh)
	require.Error(t, err)
	expected := holderFactorIdentity{token: token, holder: holder, cebEpoch: 1, holderControlEpoch: 0}
	for _, class := range classes {
		d, err := read(ctx, class, 1)
		require.NoError(t, err)
		require.EqualValues(t, 1, d.version)
		if class == HolderEligibilityDecision {
			require.NoError(t, checkGatedDirectDestinationEligibility(expected, 100, &d.eligibility))
			require.NoError(t, checkGatedDirectSourceEligibility(expected, 100, new(bool), &d.eligibility))
		} else {
			require.NoError(t, checkGatedDirectFinancialCrime(expected, 100, &d.financialCrime))
		}
		key, err := HolderDecisionKey(class, token, holder)
		require.NoError(t, err)
		valid := owner.states[string(key)]
		for _, change := range []func(*holderFinalReadState){
			func(s *holderFinalReadState) { s.version++ },
			func(s *holderFinalReadState) { s.role = "other" },
			func(s *holderFinalReadState) { s.controlEpoch++ },
			func(s *holderFinalReadState) { s.authority.version++ },
			func(s *holderFinalReadState) { s.authority.purpose = nil },
			func(s *holderFinalReadState) { s.authority.setID = []byte("other") },
			func(s *holderFinalReadState) { s.commitment = nil },
			func(s *holderFinalReadState) { s.origin = bytes.Repeat([]byte{1}, 32) },
			func(s *holderFinalReadState) { s.origin = nil },
			func(s *holderFinalReadState) { s.fieldBytes = 2049 },
			func(s *holderFinalReadState) { s.fieldBytes = 0 },
			func(s *holderFinalReadState) { s.fieldBytes = 1 },
		} {
			wrong := valid
			change(&wrong)
			owner.states[string(key)] = wrong
			got, err := read(ctx, class, 1)
			require.Error(t, err)
			require.Equal(t, holderDecisionRecord{}, got)
		}
		owner.states[string(key)] = valid
		owner.err = errors.New("fixture current owner unavailable")
		_, err = read(ctx, class, 1)
		require.ErrorIs(t, err, owner.err)
		owner.err = nil
		_, err = read(ctx, class, 2)
		require.Error(t, err)
	}
	_, err = a.readCurrentFinalDecision(n.imp, ctx, HolderEligibilityDecision, token, sp241SHolder(t, 1), 1)
	require.Error(t, err)
	_, err = a.readCurrentFinalDecision(n.imp, ctx, HolderDecisionClass("unknown"), token, holder, 1)
	require.Error(t, err)
	_, err = a.readCurrentFinalDecision(nil, ctx, HolderEligibilityDecision, token, holder, 1)
	require.Error(t, err)
	clock.End(ctx)
	root := n.commit(b)

	// Recreate the existing native store and owners from the committed root.
	n = n.restart(root)
	a, clock = bind(n, sp238Gate(t, n.store))
	successor := n.next(false)
	ctx = start(successor, 150)
	for _, class := range classes {
		_, err := read(ctx, class, 1)
		require.NoError(t, err)
	}
	// Stage a restrictive successor using ordinary native finality machinery.
	// Keep the independent current owner at the previous final until promotion.
	old := make(map[string]holderFinalReadState)
	for k, v := range owner.states {
		old[k] = v
	}
	stage(successor, 2, false)
	next := owner.states
	owner.states = old
	for _, class := range classes {
		d, err := read(ctx, class, 1)
		require.NoError(t, err)
		require.EqualValues(t, 1, d.version)
	}
	clock.End(ctx)
	n.commit(successor)
	carry = n.run(n.next(true))
	m = n.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{successor})
	n.run(n.next(false, m))
	n.run(n.next(false, n.meta(nil, nil)))
	b = n.next(false, n.meta(nil, nil))
	ctx = start(b, 190)
	owner.states = next
	for _, class := range classes {
		d, err := read(ctx, class, 1)
		require.NoError(t, err)
		require.EqualValues(t, 2, d.version)
		if class == HolderEligibilityDecision {
			require.Error(t, checkGatedDirectDestinationEligibility(expected, 190, &d.eligibility))
		} else {
			require.Error(t, checkGatedDirectFinancialCrime(expected, 190, &d.financialCrime))
		}
	}
	clock.End(ctx)
	n.commit(b)
	b = n.next(false)
	ctx = start(b, 201)
	for _, class := range classes {
		_, err := read(ctx, class, 1)
		require.Error(t, err, "expired final decision")
	}
	clock.End(ctx)
	n.revert()

	// A retained final slot is not an admitted class. Reconstruct native
	// finality owners with either no holder class or an ordinary registered
	// class that has no holder read contract.
	for _, classes := range []map[string]FinalityRecordClass{
		{"class/": n.class},
		{HolderDecisionKeyPrefix: n.class},
		{HolderDecisionKeyPrefix: owner},
		{HolderDecisionKeyPrefix: owner, holderProfileKeyPrefix: n.class},
	} {
		a, clock = bindClasses(n, sp238Gate(t, n.store), classes)
		b = n.next(false)
		ctx = start(b, 199)
		_, err = read(ctx, HolderEligibilityDecision, 1)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		clock.End(ctx)
		n.revert()
		// A context alone is not an executing finality owner either.
		ctx, err = clock.Begin(b)
		require.NoError(t, err)
		_, err = read(ctx, HolderEligibilityDecision, 1)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		clock.End(ctx)
	}
	factors = &nativeHolderFinalFactors{admission: a}
	_, _, _, _, err = factors.CurrentDestinationHolderFactors(token, recipient, 1)
	require.Error(t, err)
}
