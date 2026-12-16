package processing

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// DRWAC7NativeSources is the provisioning boundary for F09-18. Its
// appointment check includes F09-16 cold-roster eligibility and custody.
// These dependencies come from the appointed native owners for this startup.
type DRWAC7NativeSources interface {
	VerifyC7Appointment(*config.DRWAInitialProgrammeStartup) error
	C7MetachainInception(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error)
	C7ShardEffectivity(uint32, state.AccountsAdapter) (drwa.RootEffectivityReader, error)
	IsInterfaceNil() bool
}

func (pcf *processComponentsFactory) admitDRWAC7Sources(sources DRWAC7NativeSources) error {
	inputs, selected := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
	if !selected || !inputs.RequireC7Inception {
		if !check.IfNil(sources) {
			return drwa.ErrNativeC7Binding
		}
		return nil
	}
	if pcf.drwaInitialProgrammeStartup == nil {
		return fmt.Errorf("%w: authenticated initial-programme startup record unavailable", drwa.ErrNativeC7Binding)
	}
	if pcf.drwaActivationInputs == nil || pcf.drwaActivationInputs.gas == 0 {
		return fmt.Errorf("%w: selected activation GAS and capacities unavailable", drwa.ErrNativeC7Binding)
	}
	if check.IfNil(sources) {
		return fmt.Errorf("%w: appointed F09-16 custody and F09-18 native evidence supplier unavailable", drwa.ErrNativeC7Binding)
	}
	if err := sources.VerifyC7Appointment(pcf.drwaInitialProgrammeStartup.Clone()); err != nil {
		return fmt.Errorf("%w: F09-16 appointment verification: %w", drwa.ErrNativeC7Binding, err)
	}
	pcf.drwaC7Sources = sources
	return nil
}

func (pcf *processComponentsFactory) bindDRWAC7Metachain(setup *drwa.SetupOperations) error {
	if pcf.drwaC7Sources == nil {
		return nil
	}
	if pcf.drwaC7Activation == nil {
		return fmt.Errorf("%w: installed metachain activation entry unavailable", drwa.ErrNativeC7Binding)
	}
	var owner drwa.NativeSetupInceptionLeaseOwner
	var err error
	if _, bundleSelected := pcf.drwaC7Sources.(*c7BundleSources); bundleSelected &&
		pcf.drwaPrivateProducerInputs == nil {
		return fmt.Errorf("%w: selected C7 bundle has no same-lease P07/P11/GAS inputs", drwa.ErrNativePrivateProducerInputs)
	}
	if pcf.drwaPrivateProducerInputs != nil {
		bundle, selected := pcf.drwaC7Sources.(*c7BundleSources)
		if !selected || bundle == nil || !bundle.verified || !bundle.externalPin ||
			bundle.rawPin == [32]byte{} || sha256.Sum256(bundle.raw) != bundle.rawPin ||
			bundle.rawPin != pcf.drwaPrivateProducerInputs.C7RawSHA256 {
			return fmt.Errorf("%w: selected C7 raw bundle pin mismatch", drwa.ErrNativePrivateProducerInputs)
		}
		b, decodeErr := bundle.pinnedBundle()
		if decodeErr != nil || !sameC7PrivateSelection(b.CEB.Binding, pcf.drwaPrivateProducerInputs.SelectedC7) {
			return fmt.Errorf("%w: independently selected C7 token, intent, CEB or roster mismatch", drwa.ErrNativePrivateProducerInputs)
		}
		owner, err = drwa.NewNativePrivateProducerLease(setup, pcf.drwaC7Activation,
			pcf.state.AccountsAdapter(), pcf.drwaMetaHeaderTime.source, pcf.drwaPrivateProducerInputs)
	} else {
		owner, err = pcf.drwaC7Sources.C7MetachainInception(setup)
	}
	if err != nil {
		return fmt.Errorf("%w: same-lease P07/P11/GAS and rooted-effectivity source: %w", drwa.ErrNativeC7Binding, err)
	}
	inception, err := drwa.NewLeaseNativeSetupInception(setup, owner)
	if err != nil {
		return fmt.Errorf("%w: native inception owner construction: %w", drwa.ErrNativeC7Binding, err)
	}
	if pcf.drwaPrivateProducerInputs != nil {
		if err = inception.BindPrivateSelection(pcf.drwaPrivateProducerInputs.SelectedC7); err != nil {
			return fmt.Errorf("%w: selected private producer tuple: %w", drwa.ErrNativeC7Binding, err)
		}
	}
	return pcf.drwaC7Activation.BindNativeInception(inception)
}

func sameC7PrivateSelection(b C7BundleBinding, selected drwa.NativePrivateProducerBinding) bool {
	return bytes.Equal(b.TokenID, selected.TokenID) && bytes.Equal(b.IntentID, selected.IntentID) &&
		bytes.Equal(b.CEBHash, selected.CEBHash) && b.RosterSetID == selected.RosterSetID &&
		b.RosterVersion == selected.RosterVersion
}

func (pcf *processComponentsFactory) bindDRWAC7Shard(setup *drwa.SetupShard, accounts state.AccountsAdapter) error {
	if pcf.drwaC7Sources == nil {
		return nil
	}
	shard := pcf.bootstrapComponents.ShardCoordinator().SelfId()
	effectivity, err := pcf.drwaC7Sources.C7ShardEffectivity(shard, accounts)
	if err != nil {
		return fmt.Errorf("%w: shard %d local rooted-effectivity source: %w", drwa.ErrNativeC7Binding, shard, err)
	}
	return setup.BindC7RootEffectivity(effectivity)
}
