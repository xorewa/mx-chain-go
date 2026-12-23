package drwa

import (
	"bytes"
	"errors"
	"testing"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

var errClaudeCovRouteRefused = errors.New("TEST ONLY route policy refusal")

// claudeCovRecipientRoute is a TEST ONLY stand-in for the not-installed
// CEB-bound route policy owner (nativeHolderRoutePolicyOwner plus the
// recipient extension). It admits nothing by itself: it records each
// consultation and returns its configured answer, so a test can show
// whether the holder policy reached it and what the policy did with it.
type claudeCovRecipientRoute struct {
	profileErr, restrictionErr, recipientErr       error
	profileCalls, restrictionCalls, recipientCalls int
	profileBinding                                 positionTransferBinding
	profile                                        directHolderRouteProfile
}

func (r *claudeCovRecipientRoute) IsInterfaceNil() bool { return r == nil }
func (r *claudeCovRecipientRoute) VerifyDirectHolderProfile(_ *HeaderTimeContext, binding positionTransferBinding, profile directHolderRouteProfile) error {
	r.profileCalls++
	r.profileBinding, r.profile = binding, profile
	return r.profileErr
}
func (r *claudeCovRecipientRoute) VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte,
	*nativeValidation.NativeOriginalSourceAuthorization) error {
	r.restrictionCalls++
	return r.restrictionErr
}
func (r *claudeCovRecipientRoute) VerifyNativeRecipientRestrictions(*HeaderTimeContext, positionTransferBinding, *recipientSourceEffectBinding) error {
	r.recipientCalls++
	return r.recipientErr
}

// claudeCovSourceOnlyRoute is a TEST ONLY route owner without the recipient
// extension: the recipient boundary must not treat it as one.
type claudeCovSourceOnlyRoute struct{ calls int }

func (r *claudeCovSourceOnlyRoute) IsInterfaceNil() bool { return r == nil }
func (r *claudeCovSourceOnlyRoute) VerifyDirectHolderProfile(*HeaderTimeContext, positionTransferBinding, directHolderRouteProfile) error {
	r.calls++
	return nil
}
func (r *claudeCovSourceOnlyRoute) VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte,
	*nativeValidation.NativeOriginalSourceAuthorization) error {
	r.calls++
	return nil
}

// claudeCovPolicyWorld uses the standing synthetic holder world
// (qual_claude_holder_synthetic_test.go): OPEN lifecycle, bound F07 native
// current control, labelled synthetic applied plane and fence, and both
// holder decisions FINAL. The installed native policy is given only the
// TEST ONLY route owner and a labelled synthetic route profile; its
// importer registers no emergency-head owner.
type claudeCovPolicyWorld struct {
	c        *claudeHolderWorld
	p        *NativeHolderPolicy
	route    *claudeCovRecipientRoute
	reader   *currentLifecycleReader
	boundary *RollbackContainment
	header   *HeaderTimeContext
	binding  positionTransferBinding
	current  nativeRecipientCurrentBinding
	token    []byte
	holder   []byte
	shard    uint32
}

func newClaudeCovPolicyWorld(t *testing.T) *claudeCovPolicyWorld {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	t.Cleanup(func() { c.clock.End(ctx) })
	w := &claudeCovPolicyWorld{c: c, header: ctx, route: &claudeCovRecipientRoute{}}
	w.token, w.holder = views[HolderEligibilityDecision].Token, views[HolderEligibilityDecision].Holder
	w.p = c.a.NativeHolderPolicy()
	require.NotNil(t, w.p)
	require.Nil(t, w.p.route, "the fixture installs no route policy owner")
	w.p.route = w.route
	w.p.routeProfile = directHolderRouteProfile{positiveAmountBytes: 32, gateGas: 19} // labelled synthetic
	in := c.a.inputs()
	host, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, host)
	require.NoError(t, err)
	w.boundary = &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
	w.reader, err = newCurrentLifecycleReader(current, w.boundary, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	_, w.shard = ctx.HeaderIdentity()
	w.binding = positionTransferBinding{token: bytes.Clone(w.token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)}
	w.current = nativeRecipientCurrentBinding{epoch: 1, hash: bytes.Clone(c.w.ceb.hash),
		dependencies: c.w.ceb.commitment(t), position: cloneDirectBinding(w.binding)}
	return w
}

// effect is a TEST ONLY detached source-effect binding whose membership
// placeholder names the real importer and this evaluated block.
func (w *claudeCovPolicyWorld) effect() *recipientSourceEffectBinding {
	consumerHash, _ := w.header.HeaderIdentity()
	identity := valueEffectIdentity{class: directFTKind, token: bytes.Clone(w.token),
		effect: sp226Hash([]byte("TEST ONLY effect")), commitment: sp226Hash([]byte("TEST ONLY commitment"))}
	m := &recipientNativeOriginal{owner: w.c.n.imp, consumer: w.shard, producer: w.shard + 1, consumerHash: consumerHash}
	record := &directFTSourceRecord{identity: identity, destination: bytes.Clone(w.c.second)}
	return &recipientSourceEffectBinding{item: &recipientSourceItem{membership: m}, record: record,
		identity: detachNativeValueEffect(identity), destination: bytes.Clone(w.c.second)}
}

// inOriginal runs check inside the original operation's write, as the
// recipient settlement gate does, and returns the inner result. The state
// root and journal are unchanged afterwards.
func (w *claudeCovPolicyWorld) inOriginal(t *testing.T, check func() error) error {
	t.Helper()
	root, journal := qualSP224State(t, w.c.n.store)
	var inner error
	outer := w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(w.boundary, w.c.a.args.Accounts, func() error {
			inner = check()
			return inner
		})
	})
	if inner != nil {
		require.ErrorIs(t, outer, inner)
	}
	require.False(t, w.boundary.running)
	after, afterJournal := qualSP224State(t, w.c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	return inner
}

// VerifyNativeRecipientRestrictions. The deepest available case passes the
// destination-local EOA, fence, current epoch/dependency view and applied
// plane; the importer has no emergency-head owner, so the destination
// token-forward read refuses (ErrEmergencyHead) and the route owner is never
// consulted. Every other case changes one input and is refused at its own
// check, also before the route owner.
func TestQualClaudeCovRecipientNativeRestrictions(t *testing.T) {
	w := newClaudeCovPolicyWorld(t)
	plane := w.c.plane
	planeBefore := plane.calls
	err := w.inOriginal(t, func() error { return w.p.VerifyNativeRecipientRestrictions(w.reader, w.header, w.current, w.effect()) })
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, planeBefore+1, plane.calls, "the destination applied plane was verified")
	require.Equal(t, w.token, plane.last.Token)
	require.Equal(t, w.c.w.ceb.hash, plane.last.CEBHash)
	require.Zero(t, w.route.recipientCalls)

	// Outside an active original operation the reader is not live.
	require.ErrorIs(t, w.p.VerifyNativeRecipientRestrictions(w.reader, w.header, w.current, w.effect()), errDirectHolderRoute)

	other := sp226Hash([]byte("TEST ONLY other"))
	type call struct {
		reader  *currentLifecycleReader
		header  *HeaderTimeContext
		current nativeRecipientCurrentBinding
		effect  *recipientSourceEffectBinding
	}
	for _, tc := range []struct {
		name   string
		want   error
		change func(c *call)
		undo   func()
	}{
		{"no-reader", errDirectHolderRoute, func(c *call) { c.reader = nil }, nil},
		{"no-header", errDirectHolderRoute, func(c *call) { c.header = nil }, nil},
		{"no-effect", errDirectHolderRoute, func(c *call) { c.effect = nil }, nil},
		{"no-record", errDirectHolderRoute, func(c *call) { c.effect.record = nil }, nil},
		{"no-item", errDirectHolderRoute, func(c *call) { c.effect.item = nil }, nil},
		{"no-membership", errDirectHolderRoute, func(c *call) { c.effect.item.membership = nil }, nil},
		{"no-route", errDirectHolderRoute, func(*call) { w.p.route = nil }, func() { w.p.route = w.route }},
		{"route-without-recipient-owner", errDirectHolderRoute, func(*call) { w.p.route = &claudeCovSourceOnlyRoute{} },
			func() { w.p.route = w.route }},
		{"membership-of-other-importer", errDirectHolderRoute, func(c *call) { c.effect.item.membership.owner = &FinalityImport{} }, nil},
		{"membership-for-other-consumer", errDirectHolderRoute, func(c *call) { c.effect.item.membership.consumer = w.shard + 2 }, nil},
		{"membership-from-own-shard", errDirectHolderRoute, func(c *call) { c.effect.item.membership.producer = w.shard }, nil},
		{"membership-of-other-block", errDirectHolderRoute, func(c *call) { c.effect.item.membership.consumerHash = other }, nil},
		{"guarded-original", errDirectHolderRoute, func(c *call) { c.effect.roles.Guarded = true }, nil},
		{"relayed-original", errDirectHolderRoute, func(c *call) { c.effect.roles.Relayed = true }, nil},
		{"other-class", errDirectHolderRoute, func(c *call) { c.effect.identity.class = "SUPPLY" }, nil},
		{"effect-not-record", errDirectHolderRoute, func(c *call) { c.effect.identity.effect = other }, nil},
		{"other-token", errDirectHolderRoute, func(c *call) { c.current.position.token = []byte("OTHER-abcdef") }, nil},
		{"destination-not-record", errDirectHolderRoute, func(c *call) { c.effect.destination = bytes.Clone(w.holder) }, nil},
		{"epoch-not-position", errDirectHolderRoute, func(c *call) { c.current.epoch = 2 }, nil},
		{"hash-not-position", errDirectHolderRoute, func(c *call) { c.current.hash = other }, nil},
		{"no-fence", errDirectHolderRoute, func(*call) { w.c.a.fence = nil }, func() { w.c.a.fence = w.c.in }},
		{"destination-not-local-eoa", ErrHolderDecisionAdmission, func(c *call) {
			absent := bytes.Clone(w.c.second)
			absent[1] ^= 0x5a
			require.Equal(t, w.shard, w.c.a.args.Coordinator.ComputeId(absent))
			c.effect.destination, c.effect.record.destination = absent, bytes.Clone(absent)
		}, nil},
		{"fence-refuses", errClaudeCovRouteRefused, func(*call) { w.c.in.refuse = map[string]error{"fence": errClaudeCovRouteRefused} },
			func() { w.c.in.refuse = nil }},
		{"other-dependencies", errCurrentLocalDependency, func(c *call) { c.current.dependencies = other }, nil},
		{"other-current-ceb", errCurrentLocalDependency, func(c *call) {
			c.current.hash, c.current.position.cebHash = other, other
		}, nil},
		{"plane-refuses", errDirectHolderRoute, func(*call) { plane.err = errors.Join(errDirectHolderRoute, errClaudeCovRouteRefused) }, func() { plane.err = nil }},
		{"plane-deterministic-refusal", errClaudeCovRouteRefused, func(*call) { plane.err = errClaudeCovRouteRefused }, func() { plane.err = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &call{reader: w.reader, header: w.header, current: w.current, effect: w.effect()}
			c.current.position = cloneDirectBinding(w.current.position)
			tc.change(c)
			if tc.undo != nil {
				defer tc.undo()
			}
			err := w.inOriginal(t, func() error {
				return w.p.VerifyNativeRecipientRestrictions(c.reader, c.header, c.current, c.effect)
			})
			require.ErrorIs(t, err, tc.want)
			if tc.name == "plane-refuses" || tc.name == "plane-deterministic-refusal" {
				require.ErrorIs(t, err, errClaudeCovRouteRefused)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			}
			require.NotErrorIs(t, err, ErrEmergencyHead)
			require.Zero(t, w.route.recipientCalls)
		})
	}
}

// verifyDirectHolderProfileOn inside the original lifecycle: the route owner
// is consulted with the exact binding and profile and the C01 profile read
// then accepts; the route's refusal is returned unchanged; a profile other
// than the pinned one is refused before any read.
func TestQualClaudeCovRecipientDirectHolderProfileOn(t *testing.T) {
	w := newClaudeCovPolicyWorld(t)
	profile := w.p.routeProfile
	require.NoError(t, w.inOriginal(t, func() error { return w.p.verifyDirectHolderProfileOn(w.reader, w.header, w.binding, profile) }))
	require.Equal(t, 1, w.route.profileCalls)
	require.Equal(t, w.binding, w.route.profileBinding)
	require.Equal(t, profile, w.route.profile)

	w.route.profileErr = errClaudeCovRouteRefused
	err := w.inOriginal(t, func() error { return w.p.verifyDirectHolderProfileOn(w.reader, w.header, w.binding, profile) })
	require.ErrorIs(t, err, errClaudeCovRouteRefused)
	require.Equal(t, 2, w.route.profileCalls)
	w.route.profileErr = nil

	// The C01 profile read still decides after an accepting route owner.
	w.c.policy.c01Err = errClaudeHolderRollback
	err = w.inOriginal(t, func() error { return w.p.verifyDirectHolderProfileOn(w.reader, w.header, w.binding, profile) })
	require.ErrorIs(t, err, errClaudeHolderRollback)
	require.Equal(t, 3, w.route.profileCalls)
	w.c.policy.c01Err = nil

	err = w.inOriginal(t, func() error {
		return w.p.verifyDirectHolderProfileOn(w.reader, w.header, w.binding, directHolderRouteProfile{positiveAmountBytes: 32, gateGas: 20})
	})
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Equal(t, 3, w.route.profileCalls)
	// The standalone (non-original) read cannot reach the route owner.
	root, journal := qualSP224State(t, w.c.n.store)
	require.ErrorIs(t, w.p.VerifyDirectHolderProfile(w.header, w.binding, profile), errDirectHolderRoute)
	after, afterJournal := qualSP224State(t, w.c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, 3, w.route.profileCalls)
	w.p.route = nil
	err = w.inOriginal(t, func() error { return w.p.verifyDirectHolderProfileOn(w.reader, w.header, w.binding, profile) })
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Equal(t, 3, w.route.profileCalls)
}

// verifyDirectHolderRestrictionsOn inside the original lifecycle with both
// local holders, the fence and the route owner available: a source
// authorization that does not observe this source is refused before the
// route owner is consulted.
func TestQualClaudeCovRecipientDirectHolderRestrictionsOn(t *testing.T) {
	w := newClaudeCovPolicyWorld(t)
	unobserved := &nativeValidation.NativeOriginalSourceAuthorization{}
	require.Empty(t, unobserved.Snapshot().Sender)
	err := w.inOriginal(t, func() error {
		return w.p.verifyDirectHolderRestrictionsOn(w.reader, unobserved, w.header, w.binding, w.holder, w.c.second)
	})
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Zero(t, w.route.restrictionCalls)
	// The same check without an authorization, and with a refusing fence.
	err = w.inOriginal(t, func() error {
		return w.p.verifyDirectHolderRestrictionsOn(w.reader, nil, w.header, w.binding, w.holder, w.c.second)
	})
	require.ErrorIs(t, err, errDirectHolderRoute)
	w.c.in.refuse = map[string]error{"fence": errClaudeCovRouteRefused}
	err = w.inOriginal(t, func() error {
		return w.p.verifyDirectHolderRestrictionsOn(w.reader, unobserved, w.header, w.binding, w.holder, w.c.second)
	})
	require.ErrorIs(t, err, errClaudeCovRouteRefused)
	w.c.in.refuse = nil
	require.Zero(t, w.route.restrictionCalls)
}
