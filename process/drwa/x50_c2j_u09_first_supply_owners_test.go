package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// Entry 264 permits exercising this attachment in one test process. The F09
// held-site gate forbids a production assignment until P7's joined proof.
func (r *nativeFirstSupplyIngress) attachAdmittedFirstSupplyOwners(resources nativeInitialSupplyResourceOwner,
	policy supplyActionPolicyReader, programme supplyProgrammePolicyOwner) error {
	resourceOwner, resourcesOK := resources.(*classifiedInitialSupplyResources)
	actionOwner, policyOK := policy.(*nativeInitialSupplyActionPolicy)
	programmeOwner, programmeOK := programme.(*syntheticFirstSupplyProgrammeOwner)
	if r == nil || !r.belongsTo(r.setup) || !resourcesOK || !policyOK || !programmeOK ||
		resourceOwner == nil || actionOwner == nil || programmeOwner == nil ||
		resourceOwner.setup != r.setup || check.IfNil(resourceOwner.current) || resourceOwner.profile.digest == ([32]byte{}) ||
		actionOwner.ingress != r || check.IfNil(actionOwner.selection) ||
		programmeOwner.current == nil || programmeOwner.current != r.holder.args.Dependencies.current ||
		programmeOwner.current.codec == nil || check.IfNil(programmeOwner.current.host) ||
		programmeOwner.records == nil || programmeOwner.records.codec != programmeOwner.current.codec || check.IfNil(programmeOwner.evidence) ||
		!check.IfNil(r.resources) || !check.IfNil(r.policy) || !check.IfNil(r.programme) {
		return errSupplyAccounting
	}
	r.resources, r.policy, r.programme = resources, policy, programme
	return nil
}

func TestX50C2JU09AttachFirstSupplyOwnersAtomicallyAndOnce(t *testing.T) {
	ingress, _, end := r17InitialSupplyResourceWorld(t, 0)
	defer end()

	profile := r17InitialSupplyResourceProposal()
	resources, err := ingress.newClassifiedInitialSupplyResources(profile, &r17InitialSupplyProfileRead{digest: profile.digest})
	require.NoError(t, err)
	policy, err := ingress.newClassifiedInitialSupplyActionPolicy(&claudeF09P3SyntheticSelection{})
	require.NoError(t, err)
	gate := ingress.holder.args.Dependencies
	records, err := newRootLeafRecords(gate.current.codec, ingress.setup.args.AmountBytes)
	require.NoError(t, err)
	// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
	// This installed dependency fixture proves construction and ownership,
	// not authentic evidence, admission, a transaction or launch.
	programme := &syntheticFirstSupplyProgrammeOwner{current: gate.current, records: records, evidence: &qualR24FirstSupplyProgrammeEvidence{}}
	container := nativeBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, ingress.setup))
	require.NoError(t, BindNativeInitialSupplyIngress(container, ingress.setup, ingress))
	registered, err := container.Get(NativeInitialSupplyFunctionName)
	require.NoError(t, err)
	_, refusalBefore := registered.ProcessBuiltinFunction(nil, nil, nil)
	require.Error(t, refusalBefore)

	// Missing admitted inputs leave the installed ingress byte-for-byte in
	// its prior refusing state. No partial owner becomes observable.
	require.ErrorIs(t, ingress.attachAdmittedFirstSupplyOwners(resources, nil, programme), errSupplyAccounting)
	require.Nil(t, ingress.resources)
	require.Nil(t, ingress.policy)
	require.Nil(t, ingress.programme)
	require.False(t, ingress.ready(ingress.setup))
	require.ErrorIs(t, ingress.attachAdmittedFirstSupplyOwners(resources, policy, &syntheticFirstSupplyProgrammeOwner{}), errSupplyAccounting)
	require.False(t, ingress.ready(ingress.setup))
	for name, owners := range map[string][3]interface{ IsInterfaceNil() bool }{
		"typed nil resources": {(*classifiedInitialSupplyResources)(nil), policy, programme},
		"typed nil policy":    {resources, (*nativeInitialSupplyActionPolicy)(nil), programme},
		"typed nil programme": {resources, policy, (*syntheticFirstSupplyProgrammeOwner)(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, ingress.attachAdmittedFirstSupplyOwners(
				owners[0].(nativeInitialSupplyResourceOwner), owners[1].(supplyActionPolicyReader), owners[2].(supplyProgrammePolicyOwner)), errSupplyAccounting)
		})
	}

	require.NoError(t, ingress.attachAdmittedFirstSupplyOwners(resources, policy, programme))
	installed, err := NativeInitialSupplyIngressOf(container, ingress.setup)
	require.NoError(t, err)
	require.Same(t, ingress, installed)
	require.NotNil(t, ingress.resources)
	require.NotNil(t, ingress.policy)
	require.NotNil(t, ingress.programme)
	require.Same(t, resources, ingress.resources)
	require.Same(t, policy, ingress.policy)
	require.Same(t, programme, ingress.programme)
	require.True(t, ingress.ready(ingress.setup))
	_, refusalAfter := registered.ProcessBuiltinFunction(nil, nil, nil)
	require.EqualError(t, refusalAfter, refusalBefore.Error())
	_, programmeErr := programme.VerifySupplyProgramme(nil, lifecycleReadView{}, nil, nil)
	require.ErrorIs(t, programmeErr, errSupplyAccounting)

	// A second owner set cannot replace or supplement the exclusive owner.
	require.ErrorIs(t, ingress.attachAdmittedFirstSupplyOwners(resources, policy, programme), errSupplyAccounting)
	require.Same(t, resources, ingress.resources)
	require.Same(t, policy, ingress.policy)
	require.Same(t, programme, ingress.programme)
}

func TestX50C2JU09TestOnlyAttachmentRejectsMalformedOrForeignInputs(t *testing.T) {
	ingress, _, end := r17InitialSupplyResourceWorld(t, 0)
	defer end()

	profile := r17InitialSupplyResourceProposal()
	resources, err := ingress.newClassifiedInitialSupplyResources(profile, &r17InitialSupplyProfileRead{digest: profile.digest})
	require.NoError(t, err)
	policy, err := ingress.newClassifiedInitialSupplyActionPolicy(&claudeF09P3SyntheticSelection{})
	require.NoError(t, err)
	records, err := newRootLeafRecords(ingress.holder.args.Dependencies.current.codec, ingress.setup.args.AmountBytes)
	require.NoError(t, err)
	// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
	programme := &syntheticFirstSupplyProgrammeOwner{
		current:  ingress.holder.args.Dependencies.current,
		records:  records,
		evidence: &qualR24FirstSupplyProgrammeEvidence{},
	}

	for _, malformed := range []struct {
		name      string
		resources nativeInitialSupplyResourceOwner
		policy    supplyActionPolicyReader
		programme supplyProgrammePolicyOwner
	}{
		{"missing resources", nil, policy, programme},
		{"missing policy", resources, nil, programme},
		{"missing programme", resources, policy, nil},
		{"typed nil resource", (*classifiedInitialSupplyResources)(nil), policy, programme},
		{"typed nil policy", resources, (*nativeInitialSupplyActionPolicy)(nil), programme},
		{"typed nil programme", resources, policy, (*syntheticFirstSupplyProgrammeOwner)(nil)},
	} {
		t.Run(malformed.name, func(t *testing.T) {
			require.ErrorIs(t, ingress.attachAdmittedFirstSupplyOwners(malformed.resources, malformed.policy, malformed.programme), errSupplyAccounting)
			require.Nil(t, ingress.resources)
			require.Nil(t, ingress.policy)
			require.Nil(t, ingress.programme)
		})
	}

	other, _, otherEnd := r17InitialSupplyResourceWorld(t, 0)
	defer otherEnd()
	require.ErrorIs(t, other.attachAdmittedFirstSupplyOwners(resources, policy, programme), errSupplyAccounting)
	require.Nil(t, other.resources)
	require.Nil(t, other.policy)
	require.Nil(t, other.programme)
	require.Nil(t, ingress.resources)
	require.Nil(t, ingress.policy)
	require.Nil(t, ingress.programme)
}
