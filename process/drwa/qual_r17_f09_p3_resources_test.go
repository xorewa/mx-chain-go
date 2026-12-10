package drwa

import (
	"crypto/sha256"
	"errors"
	"math"
	"testing"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// Entry 253/254-R1 proposal, not an approved tariff or runtime profile.
// The physical limits are the same inert structural fixture values from
// TestQualF6Owner204InertPhysicalLayouts. The 21 gate units are from
// TestQualF6NativeInitialSupplyResourcePartition, accounting-only. No
// serviceability conclusion or deployment selection follows from either.
// Proposal: A (recommended) retain these values for disconnected component
// tests pending measured P3 scope; B defer numeric engineering until that
// measurement. Neither selects an operational profile or gate tariff.
func r17InitialSupplyResourceProposal() initialSupplyResourceProfile {
	return initialSupplyResourceProfile{
		digest: sha256.Sum256([]byte("SP2-49 P3 engineering-only resource proposal")),
		resources: nativeInitialSupplyResources{
			limits:  initialSupplyPhysicalLimits{recordBytes: 4096, amountBytes: 16, certificateBytes: 1024, members: 5, argumentBytes: 8192},
			gateGas: 21,
		},
	}
}

// Labelled test supplier for SP2-64/SP2-58's independent current-profile
// read. Only resource data are tested: no policy, appointment, certificate
// or protected write is supplied, and no original is executed.
type r17InitialSupplyProfileRead struct {
	digest [32]byte
	err    error
	calls  int
	onRead func()
	last   *HeaderTimeContext
}

func (r *r17InitialSupplyProfileRead) IsInterfaceNil() bool { return r == nil }
func (r *r17InitialSupplyProfileRead) ReadVerifiedActiveProfileDigestAt(header *HeaderTimeContext) ([32]byte, error) {
	r.calls++
	r.last = header
	if r.onRead != nil {
		r.onRead()
	}
	return r.digest, r.err
}

func r17InitialSupplyResourceWorld(t *testing.T, headerShard uint32) (*nativeFirstSupplyIngress, *HeaderTimeContext, func()) {
	t.Helper()
	store := qualRegistrationStore(t, 0)
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, store, headerShard, true)
	header, end, err := qualSP224Begin(t, hook, qualT42Header(headerShard, 1))
	require.NoError(t, err)
	n := &sp238SNode{t: t, store: store, coord: coord, gate: sp238Gate(t, store), hook: hook}
	setup := n.withSetup()
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Marshaller: setup.args.Marshaller, Hasher: setup.args.Hasher,
		Coordinator: coord, RecordBytes: setup.args.RecordBytes, Dependencies: n.gate, Setup: setup,
	})
	require.NoError(t, err)
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	return ingress, header, end
}

func TestQualR17P3ResourceConstruction(t *testing.T) {
	ingress, header, _ := r17InitialSupplyResourceWorld(t, 0)
	proposal := r17InitialSupplyResourceProposal()
	source := &r17InitialSupplyProfileRead{digest: proposal.digest}
	var nilIngress *nativeFirstSupplyIngress
	var nilOwner *classifiedInitialSupplyResources
	require.True(t, nilOwner.IsInterfaceNil())
	_, err := nilOwner.InitialSupplyResources(nil, nil, [2]int{})
	require.Error(t, err)
	_, err = nilIngress.newClassifiedInitialSupplyResources(proposal, source)
	require.Error(t, err)
	_, err = (&nativeFirstSupplyIngress{}).newClassifiedInitialSupplyResources(proposal, source)
	require.Error(t, err)
	_, err = ingress.newClassifiedInitialSupplyResources(proposal, (*r17InitialSupplyProfileRead)(nil))
	require.Error(t, err)
	for _, tc := range []struct {
		name   string
		change func(*initialSupplyResourceProfile)
		want   error
	}{
		{"no digest", func(p *initialSupplyResourceProfile) { p.digest = [32]byte{} }, errSupplyAccounting},
		{"no record", func(p *initialSupplyResourceProfile) { p.resources.limits.recordBytes = 0 }, errSupplyAccounting},
		{"above native record", func(p *initialSupplyResourceProfile) { p.resources.limits.recordBytes = 4097 }, errSupplyAccounting},
		{"above native amount", func(p *initialSupplyResourceProfile) { p.resources.limits.amountBytes = 33 }, errSupplyAccounting},
		{"no certificate budget", func(p *initialSupplyResourceProfile) { p.resources.limits.certificateBytes = 0 }, errSupplyAccounting},
		{"no member budget", func(p *initialSupplyResourceProfile) { p.resources.limits.members = 0 }, errSupplyAccounting},
		{"no shape budget", func(p *initialSupplyResourceProfile) { p.resources.limits.argumentBytes = 0 }, errSupplyAccounting},
		{"no gate budget", func(p *initialSupplyResourceProfile) { p.resources.gateGas = 0 }, ErrCarrierUnderfunded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := proposal
			tc.change(&p)
			owner, err := ingress.newClassifiedInitialSupplyResources(p, source)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, owner)
			require.Nil(t, ingress.resources)
		})
	}
	owner, err := ingress.newClassifiedInitialSupplyResources(proposal, source)
	require.NoError(t, err)
	require.False(t, owner.IsInterfaceNil())
	require.Nil(t, ingress.resources)
	// A detached component is not installation. An already-bound test ingress
	// cannot construct an alternate resource owner.
	ingress.resources = owner
	duplicate, err := ingress.newClassifiedInitialSupplyResources(proposal, source)
	require.Error(t, err)
	require.Nil(t, duplicate)
	require.Same(t, owner, ingress.resources)
	require.Zero(t, source.calls)
	// Entry 204 remains the first refusal in the real ingress. Attaching
	// resource data alone cannot install either independent policy owner.
	require.False(t, ingress.ready(ingress.setup))
	_, err = ingress.InitialSupplyResources(header, &nativeValidation.NativeOriginalSourceAuthorization{}, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Zero(t, source.calls)
}

func TestQualR17P3ResourcePublicShape(t *testing.T) {
	ingress, header, _ := r17InitialSupplyResourceWorld(t, 0)
	proposal := r17InitialSupplyResourceProposal()
	// Smaller aggregate ceiling exercises the independent total as well as
	// the individual framing ceilings. A test boundary, not another proposal.
	proposal.resources.limits.argumentBytes = 5000
	source := &r17InitialSupplyProfileRead{digest: proposal.digest}
	owner, err := ingress.newClassifiedInitialSupplyResources(proposal, source)
	require.NoError(t, err)
	// Opaque non-authorizing observation, as in TestDepR25InitialSupplyResourceReadBounds.
	// No transaction, native source authentication or policy is fabricated.
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	for _, tc := range []struct {
		name    string
		lengths [2]int
		ok      bool
	}{
		{"small", [2]int{1, 1}, true},
		{"exact aggregate", [2]int{4096, 904}, true},
		{"different shape within same full-work bucket", [2]int{2000, 3000}, true},
		{"empty first", [2]int{0, 1}, false},
		{"negative second", [2]int{1, -1}, false},
		{"first frame over", [2]int{4097, 1}, false},
		{"second frame over", [2]int{1, 4097}, false},
		{"aggregate over", [2]int{4096, 905}, false},
		{"very large first", [2]int{math.MaxInt, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := ingress.setup.args.Accounts.RootHash()
			require.NoError(t, err)
			journal := ingress.setup.args.Accounts.JournalLen()
			before := source.calls
			result, err := owner.InitialSupplyResources(header, auth, tc.lengths)
			if tc.ok {
				require.NoError(t, err)
				require.Equal(t, proposal.resources, result)
				require.Equal(t, before+1, source.calls)
				require.Same(t, header, source.last)
				left, e := result.remainingGas(100)
				require.NoError(t, e)
				require.Equal(t, uint64(79), left)
			} else {
				require.ErrorIs(t, err, errSupplyAccounting)
				require.Equal(t, nativeInitialSupplyResources{}, result)
				require.Equal(t, before, source.calls)
			}
			after, e := ingress.setup.args.Accounts.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, after)
			require.Equal(t, journal, ingress.setup.args.Accounts.JournalLen())
		})
	}
	_, err = owner.InitialSupplyResources(header, nil, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	// Independent first-frame aggregate ceiling: smaller than either frame cap.
	other, otherHeader, _ := r17InitialSupplyResourceWorld(t, 0)
	proposal.resources.limits.argumentBytes = 100
	otherOwner, err := other.newClassifiedInitialSupplyResources(proposal, source)
	require.NoError(t, err)
	before := source.calls
	result, err := otherOwner.InitialSupplyResources(otherHeader, auth, [2]int{101, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupplyResources{}, result)
	require.Equal(t, before, source.calls)
}

type r17StaleResourceContext struct {
	HeaderTimeSource
	context *HeaderTimeContext
}

func (s *r17StaleResourceContext) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.context, nil
}

func TestQualR17P3ResourceCurrentProfileAndLocus(t *testing.T) {
	ingress, header, end := r17InitialSupplyResourceWorld(t, 0)
	proposal := r17InitialSupplyResourceProposal()
	source := &r17InitialSupplyProfileRead{digest: proposal.digest}
	owner, err := ingress.newClassifiedInitialSupplyResources(proposal, source)
	require.NoError(t, err)
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	lengths := [2]int{1, 1}
	refused := func(header *HeaderTimeContext) {
		t.Helper()
		result, err := owner.InitialSupplyResources(header, auth, lengths)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, nativeInitialSupplyResources{}, result)
	}
	refused(nil)
	other, otherHeader, _ := r17InitialSupplyResourceWorld(t, 0)
	refused(otherHeader)
	require.Zero(t, source.calls)
	// Directly verify unavailable/different account owner; no binding or
	// configured state is changed by these detached invalid receiver views.
	require.Error(t, verifyInitialSupplyResourceLocus(nil, header))
	detached := *ingress.setup
	detached.source = nil
	require.Error(t, verifyInitialSupplyResourceLocus(&detached, header))
	detached.source = other.setup.source
	require.Error(t, verifyInitialSupplyResourceLocus(&detached, header))
	wrongShard, wrongHeader, _ := r17InitialSupplyResourceWorld(t, 1)
	require.Error(t, verifyInitialSupplyResourceLocus(wrongShard.setup, wrongHeader))
	source.err = errors.New("profile read unavailable")
	refused(header)
	source.err = nil
	source.digest = sha256.Sum256([]byte("different profile"))
	refused(header)
	source.digest = proposal.digest
	source.onRead = end
	refused(header)
	refused(header) // no longer current at entrance
	require.Equal(t, 3, source.calls)
	stale := *ingress.setup
	stale.source = &r17StaleResourceContext{HeaderTimeSource: ingress.setup.source, context: header}
	require.Error(t, verifyInitialSupplyResourceLocus(&stale, header), "a stale capability cannot be made current by reporting it")
}
