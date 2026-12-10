package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached read-only collaborator, never an installed programme tariff or
// authorization. The profile error must be returned before C01 can be read.
type r41RefusingRouteProfile struct {
	calls            int
	restrictionCalls int
	err              error
}

func (r *r41RefusingRouteProfile) IsInterfaceNil() bool { return r == nil }
func (r *r41RefusingRouteProfile) VerifyDirectHolderProfile(_ *HeaderTimeContext, _ positionTransferBinding, _ directHolderRouteProfile) error {
	r.calls++
	return r.err
}
func (r *r41RefusingRouteProfile) VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte, *nativeValidation.NativeOriginalSourceAuthorization) error {
	r.restrictionCalls++
	return errDirectHolderRoute
}

func TestR41HolderJoinProfileOwnerRefusesBeforeC01(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	p := c.a.NativeHolderPolicy()
	require.NotNil(t, p)
	// Same inert fixture quantities as TestQualF2NativeHolderPolicyRequiresOwningSources.
	p.routeProfile = directHolderRouteProfile{32, 19}
	refusal := errors.New("test-only route profile unavailable")
	route := &r41RefusingRouteProfile{err: refusal}
	p.route = route
	in := c.a.inputs()
	host, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, host)
	require.NoError(t, err)
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, boundary, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	binding := positionTransferBinding{token: bytes.Clone(c.w.ceb.body.token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
	root, journal := qualSP224State(t, c.n.store)
	before := c.policy.c01s
	call := func() error {
		return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, op.withWrite(boundary, c.a.args.Accounts, func() error {
				return p.verifyDirectHolderProfileOn(reader, ctx, binding, p.routeProfile)
			})
		})
	}
	require.ErrorIs(t, call(), refusal)
	require.Equal(t, 1, route.calls)
	require.Equal(t, before, c.policy.c01s)
	// A route profile that supplies no error still cannot supply C01 facts.
	route.err = nil
	c.policy.c01Err = refusal
	require.ErrorIs(t, call(), refusal)
	require.Equal(t, 2, route.calls)
	require.Greater(t, c.policy.c01s, before)
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

type r41SetupPlaneReadFault struct {
	*claudeHolderPlane
	after func()
}

func (p *r41SetupPlaneReadFault) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	err := p.claudeHolderPlane.VerifyNativeHolderAppliedPlane(header, binding)
	if err == nil && p.after != nil {
		p.after()
	}
	return err
}

// Arms a test-only read fault when the plane is read, whatever the plane
// answers. Never a plane, authority or retention service.
type r41SetupPlaneArmed struct {
	*claudeHolderPlane
	calls int
	arm   func()
}

func (p *r41SetupPlaneArmed) VerifyNativeHolderAppliedPlane(header *HeaderTimeContext, binding HolderAppliedPlaneBinding) error {
	p.calls++
	err := p.claudeHolderPlane.VerifyNativeHolderAppliedPlane(header, binding)
	p.arm()
	return err
}

func TestR41HolderJoinCurrentSetupRefusesPlaneAndAbsentLiveRecords(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	r, err := NewNativeDirectPositionContext(c.w.setup, c.a)
	require.NoError(t, err)
	body := c.w.ceb.body
	view := lifecycleReadView{token: bytes.Clone(body.token), cebHash: bytes.Clone(c.w.ceb.hash),
		cebEpoch: body.epoch, closurePlan: bytes.Clone(body.closurePlan), supplyOrigin: bytes.Clone(body.supplyOrigin),
		supplyOriginShard: body.supplyOriginShard, tokenType: body.tokenType, activation: "Active", lifecycle: "OPEN"}
	root, journal := qualSP224State(t, c.n.store)
	refusal := errors.New("test-only current plane unavailable")
	require.NoError(t, c.w.setup.VerifySetupReadiness(view.token, view.cebEpoch))
	// The detached live record arguments contain no supply/position state.
	// The actual retained and live readers must refuse rather than infer it.
	require.ErrorIs(t, r.VerifyLocalSetupState(ctx, view, nil, nil), errSetupLocalState)
	supply := c.w.n.value(sp238SOuterKey(supplyStatePrefix, string(view.token)))
	positions := c.w.n.value(sp238SOuterKey(positionTrackingPrefix, string(view.token)))
	require.NotEmpty(t, supply)
	require.NotEmpty(t, positions)
	// Control: the same valid live records with the plane available.
	require.NoError(t, r.VerifyLocalSetupState(ctx, view, supply, positions))
	// Only the plane becomes unavailable. The plane read is attempted and
	// refused, and nothing after it is read: an initialization-marker read
	// fault armed by that plane call is never reached.
	setupMarker, err := c.w.setup.codec.frame(view.token)
	require.NoError(t, err)
	setupMarker = append([]byte(setupInitializedPrefix), setupMarker...)
	downstream := errors.New("test-only read after the plane check")
	liveStore := c.n.store.AccountsAdapter
	armedFault := &claudeHolderReadFault{AccountsAdapter: liveStore, err: downstream}
	armed := &r41SetupPlaneArmed{claudeHolderPlane: c.plane, arm: func() { armedFault.key = setupMarker }}
	planeUnavailable := func(planeErr error) error {
		armedFault.key = nil
		c.plane.err = planeErr
		c.a.plane, c.n.store.AccountsAdapter = armed, armedFault
		defer func() { c.plane.err, c.a.plane, c.n.store.AccountsAdapter = nil, c.plane, liveStore }()
		return r.VerifyLocalSetupState(ctx, view, supply, positions)
	}
	err = planeUnavailable(refusal)
	require.ErrorIs(t, err, errSetupLocalState)
	require.NotErrorIs(t, err, downstream, "refused at the plane, before the marker read")
	require.Equal(t, 1, armed.calls, "the plane read was attempted")
	// The same armed fault is reached when the plane is available.
	require.ErrorIs(t, planeUnavailable(nil), downstream)
	require.Equal(t, 2, armed.calls)
	require.NoError(t, r.VerifyLocalSetupState(ctx, view, supply, positions))
	// Refuse inconsistent live metadata without writing it into the store.
	require.ErrorIs(t, r.VerifyLocalSetupState(ctx, view, supply, nil), errSetupLocalState)
	// The already verified plane is unchanged; the next independent
	// read can still fail. Reuse the existing actual-store fault wrappers.
	original := c.n.store.AccountsAdapter
	plane := &r41SetupPlaneReadFault{claudeHolderPlane: c.plane}
	c.a.plane = plane
	defer func() {
		c.a.plane = c.plane
		c.n.store.AccountsAdapter = original
	}()
	marker, err := c.w.setup.codec.frame(view.token)
	require.NoError(t, err)
	marker = append([]byte(setupInitializedPrefix), marker...)
	readFault := &claudeHolderReadFault{AccountsAdapter: original, err: refusal}
	c.n.store.AccountsAdapter = readFault
	plane.after = func() { readFault.key = marker }
	require.ErrorIs(t, r.VerifyLocalSetupState(ctx, view, supply, positions), refusal)
	c.n.store.AccountsAdapter = original
	historyFault := &f2PriorReadFault{AccountsAdapter: original}
	c.n.store.AccountsAdapter = historyFault
	plane.after = func() { historyFault.at = "main unavailable" }
	require.ErrorIs(t, r.VerifyLocalSetupState(ctx, view, supply, positions), errF2PriorUnavailable)
	c.n.store.AccountsAdapter = original
	plane.after = nil
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestR41HolderJoinClearanceRefusesChangedRegisteredPair(t *testing.T) {
	// The existing synthetic world with both decisions final, whose clearance
	// TestQualClaudeHolderSyntheticBothClassesFinal accepts with the intact registry.
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	view := views[HolderFinancialCrimeDecision]
	clearance := func() error {
		return c.a.verifyCurrentNativeHolderClearance(ctx, view.Token, view.Holder, view.CEBEpoch, c.w.ceb.hash)
	}
	classes := c.n.imp.args.Classes
	original := classes[holderProfileKeyPrefix]
	require.NotNil(t, original)
	require.NotNil(t, classes[HolderDecisionKeyPrefix])
	// Control: the intact registered pair clears.
	require.NoError(t, clearance())
	// A collaborator no longer returns its installed class pair. This is
	// contradictory detached registry state; no decision is written or used.
	// Only the profile class entry is removed.
	root, journal := qualSP224State(t, c.n.store)
	delete(classes, holderProfileKeyPrefix)
	err := clearance()
	classes[holderProfileKeyPrefix] = original
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	// Restored, the same pair clears again.
	require.NoError(t, clearance())
}

// Each detached registry inconsistency is exercised against the same accepted
// native FINAL fixture, then restored. No holder state may be changed.
func r41AssertClearancePairRefusal(t *testing.T, change func(*claudeHolderWorld) (*HolderDecisionAdmission, func())) {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	view := views[HolderFinancialCrimeDecision]
	clearance := func(a *HolderDecisionAdmission) error {
		return a.verifyCurrentNativeHolderClearance(ctx, view.Token, view.Holder, view.CEBEpoch, c.w.ceb.hash)
	}
	require.NoError(t, clearance(c.a))
	root, journal := qualSP224State(t, c.n.store)
	root = bytes.Clone(root)

	// Restore even if the refusal or state assertion fails.
	func() {
		target, restore := change(c)
		defer restore()
		require.ErrorIs(t, clearance(target), ErrHolderDecisionAdmission)
		after, afterJournal := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}()
	require.NoError(t, clearance(c.a))
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestR41HolderJoinClearanceRefusesWrongClassType(t *testing.T) {
	r41AssertClearancePairRefusal(t, func(c *claudeHolderWorld) (*HolderDecisionAdmission, func()) {
		classes := c.n.imp.args.Classes
		original := classes[holderProfileKeyPrefix]
		// A real class of the wrong kind, not an absent entry.
		classes[holderProfileKeyPrefix] = classes[HolderDecisionKeyPrefix]
		return c.a, func() { classes[holderProfileKeyPrefix] = original }
	})
}

func TestR41HolderJoinClearanceRefusesForeignAdmission(t *testing.T) {
	r41AssertClearancePairRefusal(t, func(c *claudeHolderWorld) (*HolderDecisionAdmission, func()) {
		in := c.a.inputs()
		other, err := NewHolderDecisionAdmission(c.a.args)
		require.NoError(t, err)
		require.NoError(t, other.SetHeaderTimeSource(in.source))
		require.NoError(t, other.SetAuthority(in.authority))
		require.NoError(t, other.SetAccount(in.account))
		require.NoError(t, other.SetPlane(in.plane))
		require.NoError(t, other.SetFence(in.fence))
		// The public installation refuses this mismatch. Use the existing
		// internal binding only to exercise the reader's own refusal of a
		// detached inconsistent admission, not to install a new writer.
		require.ErrorIs(t, other.BindLocalFinalityAndNativeHolderPolicy(in.finality, c.writer, 0, 0), ErrHolderDecisionAdmission)
		require.NoError(t, other.bindLocalFinality(in.finality, c.a.NativeHolderPolicy()))
		require.NotNil(t, in.nativeCurrent)
		require.NoError(t, other.BindNativeCurrentControl(in.nativeCurrent.setup))
		otherInputs := other.inputs()
		require.Same(t, in.nativeCurrent.setup, otherInputs.nativeCurrent.setup)
		require.Equal(t, in.nativeCurrent.domain, otherInputs.nativeCurrent.domain)
		require.Equal(t, in.nativeCurrent.domainSource(), otherInputs.nativeCurrent.domainSource())
		in.nativeCurrent, otherInputs.nativeCurrent = nil, nil
		require.True(t, in == otherInputs, "all other input owners must be identical")
		require.Same(t, c.a.NativeHolderPolicy(), other.NativeHolderPolicy())
		require.Same(t, c.a, c.writer.admission)
		require.NotSame(t, c.a, other)
		// Only the call receiver differs: the original registry is untouched.
		return other, func() {}
	})
}

func TestR41HolderJoinClearanceRefusesDifferentProfileWriter(t *testing.T) {
	r41AssertClearancePairRefusal(t, func(c *claudeHolderWorld) (*HolderDecisionAdmission, func()) {
		profile := c.n.imp.args.Classes[holderProfileKeyPrefix].(*registeredHolderProfileClass)
		original := profile.writer
		other, err := NewHolderNativeWriter(c.a)
		require.NoError(t, err)
		require.NotSame(t, original, other)
		profile.writer = other
		return c.a, func() { profile.writer = original }
	})
}

func TestR41HolderJoinClearanceRefusesCopiedDecisionClass(t *testing.T) {
	r41AssertClearancePairRefusal(t, func(c *claudeHolderWorld) (*HolderDecisionAdmission, func()) {
		classes := c.n.imp.args.Classes
		original := classes[HolderDecisionKeyPrefix].(*registeredHolderDecisionClass)
		detached := *original
		require.NotSame(t, original, &detached)
		classes[HolderDecisionKeyPrefix] = &detached
		return c.a, func() { classes[HolderDecisionKeyPrefix] = original }
	})
}

func TestR41HolderJoinClearanceRefusesCopiedProfileClass(t *testing.T) {
	r41AssertClearancePairRefusal(t, func(c *claudeHolderWorld) (*HolderDecisionAdmission, func()) {
		classes := c.n.imp.args.Classes
		original := classes[holderProfileKeyPrefix].(*registeredHolderProfileClass)
		detached := *original
		require.NotSame(t, original, &detached)
		classes[holderProfileKeyPrefix] = &detached
		return c.a, func() { classes[holderProfileKeyPrefix] = original }
	})
}

// The existing current-position interface returns only the token, not a
// current epoch, hash, resource or admission. This detached absent-data
// case must not be converted into an ordinary transfer.
type r41IncompleteDirectCurrent struct {
	*nativeDirectPositionContext
	calls int
}

func (r *r41IncompleteDirectCurrent) CurrentDirectPositionBinding(_ *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	r.calls++
	return positionTransferBinding{token: bytes.Clone(token)}, nil
}

func TestR41HolderJoinOriginalRefusesIncompleteCurrentAndRouteSource(t *testing.T) {
	var observed *r41IncompleteDirectCurrent
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
			current, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
			require.NoError(t, err)
			observed = &r41IncompleteDirectCurrent{nativeDirectPositionContext: current}
			owner.args.Current = observed
			owner.args.PositiveAmountBytes, owner.args.DirectHolderGas = 32, 1 // existing inert fixture widths
			// The actual original processor still authenticates the signed
			// transaction. The later route construction has lost its own
			// verification source and must refuse the incomplete binding.
			owner.args.Source.Coordinator = nil
			require.True(t, owner.SelectOriginal(tx))
		})
	require.NotNil(t, observed)
	require.Equal(t, 1, observed.calls)
}

func TestR41HolderJoinRestrictionsRefuseUnrelatedOriginal(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, _, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	p := c.a.NativeHolderPolicy()
	route := &r41RefusingRouteProfile{}
	p.route = route
	in := c.a.inputs()
	host, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, host)
	require.NoError(t, err)
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
	reader, err := newCurrentLifecycleReader(current, boundary, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	binding := positionTransferBinding{token: bytes.Clone(c.w.ceb.body.token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
	root, journal := qualSP224State(t, c.n.store)
	count := 0
	// The real native processor supplies its own source receipt. Present
	// that unrelated receipt to a read-only predicate for a different
	// holder in the existing synthetic world; it must refuse before route
	// policy. No identity is fabricated and the original binder refuses.
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueRemoteBatchSourceUnavailable, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			binder := owner.args.BatchSource.(*qualF6UnavailableBatchSource)
			binder.observe = func(_ *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
				count++
				require.NotEqual(t, c.w.holder, auth.Snapshot().Sender)
				c.in.calls = nil
				err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, op.withWrite(boundary, c.a.args.Accounts, func() error {
						return p.verifyDirectHolderRestrictionsOn(reader, auth, ctx, binding, c.w.holder, c.second)
					})
				})
				require.ErrorIs(t, err, errDirectHolderRoute)
				require.Contains(t, c.in.calls, "fence")
				require.Zero(t, route.restrictionCalls)
			}
		})
	require.Equal(t, 1, count)
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// A classified batch is not OPEN merely because the source observation
// exists. Use the existing SETUP replica fixture; the source host is
// deliberately inert and must not be asked to perform a batch.
func TestR41HolderJoinBatchRefusesExistingSetupLifecycle(t *testing.T) {
	w := sp241SNewOn(t, 0, "preserve-and-close", "SETUP")
	root, journal := qualSP224State(t, w.n.store)
	carrier := &claudeAcceptCarrier{sp247Host: &sp247Host{t: t}}
	binder := &claudeAcceptBatchSource{inner: &qualF6UnavailableBatchSource{}, host: carrier}
	component := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: w.setup, BatchSource: binder, BatchMaxLegs: 1, BatchMaxAmountBytes: 32,
	}}
	checked := 0
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueRemoteBatchSourceUnavailable, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			selected, err := owner.selectedOriginal(tx)
			require.NoError(t, err)
			require.Equal(t, w.ceb.body.token, selected.token)
			require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, selected.function)
			owner.args.BatchSource.(*qualF6UnavailableBatchSource).observe = func(_ *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
				// The component fixture only supplies its independent
				// evaluated SETUP view. It does not supply an OPEN effect,
				// source accounting, resource or selected carrier.
				selected.header = w.n.context
				out, e := component.executeOriginalBatch(tx, &vmcommon.ContractCallInput{}, selected, auth)
				require.ErrorIs(t, e, errLifecycleClosed)
				require.Nil(t, out)
				// A rollback failure in this same refusing component must
				// be an execution fault, never a business refusal.
				rollback := errors.New("test-only rollback unavailable")
				w.n.store.revertErr = rollback
				out, e = component.executeOriginalBatch(tx, &vmcommon.ContractCallInput{}, selected, auth)
				w.n.store.revertErr = nil
				require.ErrorIs(t, e, vm.ErrDRWAExecution)
				require.ErrorIs(t, e, errLifecycleClosed)
				require.ErrorIs(t, e, rollback)
				require.Nil(t, out)
				checked++
			}
		})
	require.Equal(t, 1, checked)
	require.Equal(t, 2, binder.calls)
	require.Zero(t, carrier.prepares)
	require.Zero(t, carrier.finishes)
	after, afterJournal := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestR41HolderJoinClearanceRefusesUnavailableFinalTime(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	defer c.clock.End(ctx)
	defer c.n.imp.EndBlock(false)
	view := views[HolderFinancialCrimeDecision]
	flags := c.n.imp.args.HolderPriorFlags.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	previous := flags.IsFlagEnabledInEpochCalled
	defer func() { flags.IsFlagEnabledInEpochCalled = previous }()
	calls := 0
	flags.IsFlagEnabledInEpochCalled = func(f core.EnableEpochFlag, epoch uint32) bool {
		calls++
		return previous(f, epoch)
	}
	root, journal := qualSP224State(t, c.n.store)
	record, err := c.a.readCurrentFinalDecision(c.n.imp, ctx, view.Class, view.Token, view.Holder, view.CEBEpoch)
	require.NoError(t, err)
	require.Equal(t, c.w.ceb.hash, record.finalCEBHash)
	// Measure the independent read's predicate calls, then make the
	// same immutable header's flag owner unavailable at its next read.
	// This is a refusal, not a new time value or a policy selection.
	count := calls
	require.Positive(t, count)
	calls = 0
	flags.IsFlagEnabledInEpochCalled = func(f core.EnableEpochFlag, epoch uint32) bool {
		calls++
		return calls <= count && previous(f, epoch)
	}
	require.ErrorIs(t, c.a.verifyCurrentNativeHolderClearance(ctx, view.Token, view.Holder, view.CEBEpoch, c.w.ceb.hash), ErrUnavailableHeaderTime)
	require.Equal(t, count+1, calls)
	after, afterJournal := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
