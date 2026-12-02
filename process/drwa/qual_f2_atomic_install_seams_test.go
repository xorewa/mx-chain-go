package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

type f2MissingRegistrationOutput struct {
	calls int
}

func (a *f2MissingRegistrationOutput) registerTokenForAuthenticatedCreationOwned(_ *rollbackOperation, _ *HeaderTimeContext,
	_, _, _, _, _, _, _, _ []byte, _ uint32,
	_ func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	a.calls++
	return nil, nil
}

func TestQualF2RegistrationCallRefusesMissingOwnedOutput(t *testing.T) {
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	t.Cleanup(f.end)
	ctx, err := f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	root, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	admission := &f2MissingRegistrationOutput{}
	var owner *registrationCallOwner
	err = f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		owner = &registrationCallOwner{admission: admission, operation: operation, context: ctx}
		return nil, owner.RegisterTokenForAuthenticatedCreation(f.owner.id, f.v.body, f.body.issuer, f.owner.manager,
			f.body.requestedTokenFamily, f.v.profile, f.v.name, f.v.ticker, 6, func(accounts state.AccountsAdapter, _, _, _, _, _ []byte, _ uint32, _ [][]byte) ([]byte, *vmcommon.VMOutput, error) {
				t.Fatal("a missing-output collaborator must not call the creator")
				return nil, nil, nil
			})
	})
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.Equal(t, 1, admission.calls)
	require.Nil(t, owner.DRWARegistrationOutput())
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
}

func TestQualF2SetupAdminStateRefusesDecoderFailure(t *testing.T) {
	w := sp238AdminWorldNew(t, nil)
	args := w.verifier.args
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	calls := 0
	args.newDecoder = func(codec *registrationRecords) (*cebDecoder, error) {
		calls++
		require.NotNil(t, codec)
		return newCEBDecoder(nil)
	}
	verifier, err := NewSetupAdminState(args)
	require.ErrorIs(t, err, ErrSetupAdminState)
	require.ErrorIs(t, err, errCEBBody)
	require.Nil(t, verifier)
	require.Equal(t, 1, calls)
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
}

type f2SupplyCreator struct {
	supplyNativeCreator
	fault string
	cause error
}

func (c f2SupplyCreator) BuiltInFunctionContainer() vmcommon.BuiltInFunctionContainer {
	return f2SupplyContainer{BuiltInFunctionContainer: c.supplyNativeCreator.BuiltInFunctionContainer(), fault: c.fault, cause: c.cause}
}

type f2SupplyContainer struct {
	vmcommon.BuiltInFunctionContainer
	fault string
	cause error
}

func (c f2SupplyContainer) Get(name string) (vmcommon.BuiltinFunction, error) {
	switch c.fault {
	case "get":
		return nil, c.cause
	case "type":
		return c.BuiltInFunctionContainer.Get(core.BuiltInFunctionESDTTransfer)
	default:
		return c.BuiltInFunctionContainer.Get(name)
	}
}

func TestQualF2SupplyConstructorRefusesCollaboratorFaults(t *testing.T) {
	cause := errors.New("synthetic native constructor refusal")
	for _, fault := range []string{"discarded read then refusal", "discarded read then success", "get", "type"} {
		t.Run(fault, func(t *testing.T) {
			f := qualSupplyOperationFixture(t, core.BuiltInFunctionESDTLocalMint)
			root, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			args := f.args
			failing := &qualCICovFailingAccounts{AccountsAdapter: args.Accounts}
			args.Accounts = failing
			want := errRouteNativeGuard
			switch fault {
			case "discarded read then refusal", "discarded read then success":
				want = errQualCICovStore
			case "get":
				want = cause
			}
			calls := 0
			op, err := newSupplyNativeOperation(args, f.input.Function, func(a nativeBuiltins.ArgsCreateBuiltInFunctionContainer) (supplyNativeCreator, error) {
				calls++
				if fault == "discarded read then refusal" || fault == "discarded read then success" {
					_, readErr := a.Accounts.GetExistingAccount(f.source)
					require.ErrorIs(t, readErr, errQualCICovStore)
					if fault == "discarded read then refusal" {
						return nil, cause
					}
				}
				creator, err := concreteSupplyNativeCreator(a)
				require.NoError(t, err)
				return f2SupplyCreator{supplyNativeCreator: creator, fault: fault, cause: cause}, nil
			})
			require.ErrorIs(t, err, want)
			require.Nil(t, op)
			require.Equal(t, 1, calls)
			if want == errQualCICovStore {
				require.Equal(t, 1, failing.calls)
			} else {
				require.Zero(t, failing.calls)
			}
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestQualF2PhaseDispatchRefusesMissingCollaborators(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	require.Nil(t, f.owner.extensions)
	outcome := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, ErrPhaseDriver }
	require.ErrorIs(t, f.owner.SetPhaseDriverOperations(nil, outcome, outcome), ErrInvalidRegistryRegistration)
	require.Nil(t, f.owner.extensions)
}

func TestQualF2PhaseDispatchPublishesOnlyCompleteSet(t *testing.T) {
	c := sp238ChainNew(t)
	presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, presenter.SetPhase(ConvergenceFamilyBootstrap, BootstrapReadinessPhase, c.phase, c.origin))
	peer := qualGenesisAccounts(t, false)
	fresh := func() *MetaClassification {
		t.Helper()
		owner, err := NewMetaClassification(ArgsMetaClassification{Accounts: c.meta.store, PeerAccounts: peer, Coordinator: qualRegistrationCoordinator()})
		require.NoError(t, err)
		return owner
	}
	before, err := c.meta.store.RootHash()
	require.NoError(t, err)
	journal := c.meta.store.JournalLen()
	oldDriverError := errors.New("existing driver")
	oldOutcomeError := errors.New("existing outcome")
	oldDriver := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, oldDriverError
	}
	oldOutcome := func(*vmcommon.ContractCallInput) (uint64, error) { return 7, oldOutcomeError }
	bootstrap := func(input *vmcommon.ContractCallInput) (uint64, error) {
		_, _, result, err := c.origin.Outcome(input)
		return result.Completion, err
	}
	activation := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, ErrPhaseDriver }
	for _, priced := range []bool{false, true} {
		drivers, err := NewPhaseDrivers(c.origin, presenter)
		require.NoError(t, err)
		if priced {
			require.NoError(t, drivers.SetAcknowledgePrice(1))
		}
		owner := fresh()
		require.ErrorIs(t, owner.SetPhaseDriverOperations(drivers, nil, activation), ErrInvalidRegistryRegistration)
		require.ErrorIs(t, owner.SetPhaseDriverOperations(drivers, bootstrap, nil), ErrInvalidRegistryRegistration)
		require.Nil(t, owner.extensions)
		require.Nil(t, owner.current.extensions)
		require.NoError(t, owner.SetPhaseDriverOperations(drivers, bootstrap, activation))
		require.Same(t, owner.extensions, owner.current.extensions)
		for _, name := range PhaseDriverFunctionNames() {
			if name == PhaseAcknowledgeFunctionName && !priced {
				require.NotContains(t, owner.extensions.drivers, name)
			} else {
				require.NotNil(t, owner.extensions.drivers[name], name)
			}
		}
		require.Len(t, owner.extensions.outcomes, 2)
		require.NotNil(t, owner.extensions.outcomes[BootstrapStateFunctionName])
		require.NotNil(t, owner.extensions.outcomes[ActivationStateFunctionName])

		for _, conflict := range []string{ActivationStateRedriveFunctionName, BootstrapStateFunctionName, ActivationStateFunctionName} {
			owner := fresh()
			if conflict == ActivationStateRedriveFunctionName {
				require.NoError(t, owner.SetDriverOperation(conflict, oldDriver))
			} else {
				require.NoError(t, owner.SetCarrierOutcome(conflict, oldOutcome))
			}
			original := owner.extensions
			require.ErrorIs(t, owner.SetPhaseDriverOperations(drivers, bootstrap, activation), ErrInvalidRegistryRegistration)
			require.Same(t, original, owner.extensions)
			require.Same(t, original, owner.current.extensions)
			if conflict == ActivationStateRedriveFunctionName {
				require.Len(t, original.drivers, 1)
				_, _, err = original.drivers[conflict](nil, 0)
				require.ErrorIs(t, err, oldDriverError)
				require.Empty(t, original.outcomes)
			} else {
				require.Empty(t, original.drivers)
				require.Len(t, original.outcomes, 1)
				gas, err := original.outcomes[conflict](nil)
				require.ErrorIs(t, err, oldOutcomeError)
				require.Equal(t, uint64(7), gas)
			}
		}
	}
	after, err := c.meta.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, c.meta.store.JournalLen())
}
