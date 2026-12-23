//go:build linux

package drwa

// C22 (lead R1 of C19, staged cd04aca78c49): in an ordinary or readiness
// package the sealed operator (launch_startup_view.py:1338-1339) publishes
// no manifest.json in the original release view, and it publishes that
// record only there, before the node process starts (:1463). The shard
// observer factory (factory/processing/drwaFinalityImport.go:730-737) still
// bound the native registration application retention. Since C19 its
// authorization refuses on that absent record, so a block carrying a fresh
// registration application failed PrepareRegistrationApplicationCommit
// (registrationAckShardApplication.go prepare) and with it the observer's
// state commit (process/block/shardblockProposal.go:493-499), while a
// validator, which never binds, committed the same block. The cases run the
// real native writer on real encoded registration legs and the production
// binding on the real release-view reads inside the private user+mount
// namespace harness.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type c22Node struct {
	Name         string
	BindErr      string
	Unpublished  bool
	Bound        bool
	Observed     int
	PrepareErr   string
	PrepareClass vm.DRWAErrorClass
	Held         bool
	Committed    bool
	Root         string
	Terminal     bool
	TerminalErr  string
}

// c22Execute runs one shard-0 block that carries the real native
// registration application of leg, as the shard proposal commit composes
// it: the native writer, then PrepareRegistrationApplicationCommit, then the
// account commit only if prepare succeeded (shardblockProposal.go:493-503).
// bind is nil for a validator, which never binds the application.
func c22Execute(t *testing.T, name string, leg vmcommon.OutputTransfer, bind func(*RegistrationAckShardSelection) error) c22Node {
	t.Helper()
	const shard uint32 = 0
	token := []byte(sp232Token)
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coord, sp232Holder(shard, 7)))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	registry, err := NewShardRegistry(store, shard)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	_, err = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{token, make([]byte, 8), make([]byte, 8)}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName,
	})
	require.NoError(t, err)
	rootBefore, err := store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: mar, Hasher: hasher, Classifier: registry,
		BuiltIns: creator.BuiltInFunctionContainer(), Shard: shard, ShardOf: coord.ComputeId, Domain: func() []byte { return bytes.Clone(sp232Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	binding, err := NewRegistrationBindingSource(store, mar, hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, destination.SetGenesisBindingSource(binding))
	header := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: func() common.BlockInfo { return holders.NewBlockInfo(hash, header.Nonce, rootBefore) }}
	wrapper, err := state.NewAccountsDBApi(store, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	retention := &registrationAckSourceObserver{}
	source := &registrationAckApplicationTestSource{sp222Source: &sp222Source{}, registrationAckSourceObserver: retention}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher, SelfShardID: shard, Source: source,
		RecipientEvidenceBytes: 65536, RecipientProofFlags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RecipientProofTrieDepth: 5,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{}, Integrity: &canonicalTestIntegrity{},
		Exclusions: exclusions, MaxRecordBytes: 4096, Activation: func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || round != header.Round {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}})
	require.NoError(t, err)
	selection, err := NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	got := c22Node{Name: name}
	if bind != nil {
		err = bind(selection)
		got.BindErr, got.Unpublished = regackNSErr(err), errors.Is(err, errRegistrationSourceUnpublished)
	}
	got.Bound = owner.registrationApplication != nil

	require.NoError(t, registry.BeginExecution())
	require.NoError(t, owner.BeginBlock(header, hash))
	out, err := destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), leg, "C22 real native registration application"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	if got.Bound {
		got.Observed = len(owner.registrationApplication.items)
	}
	prepareErr := owner.PrepareRegistrationApplicationCommit(hash)
	got.PrepareErr, got.PrepareClass = regackNSErr(prepareErr), vm.ClassOfDRWAError(prepareErr)
	if prepareErr == nil {
		root, commitErr := store.Commit()
		require.NoError(t, commitErr)
		require.NoError(t, registry.Committed())
		owner.EndBlock(true)
		got.Committed, got.Root = true, hex.EncodeToString(root)
	} else {
		// CommitBlockProposalState returns before commitStateForHeader.
		require.NoError(t, store.RevertToSnapshot(0))
		owner.EndBlock(false)
	}
	got.Held = retention.selected != nil
	terminal, err := selection.StartNativeApplicationTerminalObserver()
	got.Terminal, got.TerminalErr = terminal != nil, regackNSErr(err)
	if terminal != nil {
		require.NoError(t, terminal.Close())
	}
	return got
}

func TestC22RegackNSOrdinaryPackageObserverCommitsLikeValidator(t *testing.T) {
	if regackNSInChild(t) {
		if !regackNSEnter(t) {
			return
		}
		_, _, legs := dep2Round29RegistrationLegs(t)
		f := regackNSNewRoleFixture(t)
		production := func(s *RegistrationAckShardSelection) error { return s.BindNativeApplicationRetention(f.databases[0]) }
		var got []c22Node
		got = append(got, c22Execute(t, "validator", legs[0], nil))
		// Control: a lifecycle package publishes the admission before start;
		// the owning observer binds and holds the exact pending paths.
		got = append(got, c22Execute(t, "admitted-observer", legs[0], production))
		// The same lifecycle package after this observer restarted as a new
		// process (a persisted start): the operator issued its one grant for
		// the first process (launch_startup_view.py publisher), so the
		// published grant names a process that has exited, started before
		// this one.
		gone := exec.Command("/bin/true")
		require.NoError(t, gone.Run())
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.Subject.PID = gone.ProcessState.Pid()
				g.Subject.StartTicks--
			}
		})
		got = append(got, c22Execute(t, "restarted-observer", legs[0], production))
		// The same pid with earlier start ticks is an earlier process as
		// well. A grant naming this or a later process is not
		// (TestC22RegackNSGrantElsewhereRequiresVerifiedEarlierGrant).
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.Subject.StartTicks--
			}
		})
		got = append(got, c22Execute(t, "pid-reused-observer", legs[0], production))
		// Not this answer, so the binding and its refusal stay as before: a
		// grant not yet published (a persisted start in a new operator
		// session: the publisher issues it once the process exists) and a
		// grant for another backing store (even one naming another process).
		f.install(nil, nil)
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "observer0.json")))
		got = append(got, c22Execute(t, "grant-unpublished-observer", legs[0], production))
		f.install(nil, func(name string, g *registrationLocalGrant) {
			if name == "observer0" {
				g.BackingPath, g.Subject.PID = f.databases[1], gone.ProcessState.Pid()
			}
		})
		got = append(got, c22Execute(t, "foreign-grant-observer", legs[0], production))
		f.install(nil, nil)
		// Ordinary or readiness package: no manifest.json is ever published.
		require.NoError(t, os.Remove(filepath.Join(regackNSStage, "manifest.json")))
		_, err := os.Lstat(filepath.Join(registrationSourceRelease, "manifest.json"))
		require.True(t, os.IsNotExist(err))
		got = append(got, c22Execute(t, "ordinary-observer", legs[0], production))
		// A writable view is not the operator's sealed release view: its
		// absent record is not taken as an ordinary package, the binding
		// stays and its authorization refuses as before.
		regackNSRemountRelease(t, false)
		got = append(got, c22Execute(t, "writable-release-observer", legs[0], production))
		regackNSRemountRelease(t, true)
		// No release view at all is not an operator's ordinary package: the
		// binding stays and its authorization keeps the node-local class
		// (TestQualR22NativeRegistrationSelectionRequiresRunningOwner).
		regackNSUnbindRelease(t)
		got = append(got, c22Execute(t, "release-absent-observer", legs[0], production))
		regackNSEmit(got)
		return
	}
	var got []c22Node
	regackNSSpawn(t, "./node", &got)
	require.Len(t, got, 9)
	validator, admitted, restarted, reused, unpublished, foreign := got[0], got[1], got[2], got[3], got[4], got[5]
	ordinary, writable, absent := got[6], got[7], got[8]
	require.True(t, validator.Committed)
	require.NotEmpty(t, validator.Root)
	assert.Equal(t, c22Node{Name: "validator", PrepareClass: vm.DRWADeterministic, Committed: true, Root: validator.Root}, validator)
	assert.Equal(t, c22Node{Name: "admitted-observer", Bound: true, Observed: 1, PrepareClass: vm.DRWADeterministic,
		Held: true, Committed: true, Root: validator.Root, Terminal: true}, admitted)
	// A restarted observer of a lifecycle package can never be authorized:
	// it binds nothing and commits as a validator.
	assert.Equal(t, c22Node{Name: "restarted-observer", BindErr: "unavailable", Unpublished: true, PrepareClass: vm.DRWADeterministic,
		Committed: true, Root: validator.Root}, restarted)
	assert.Equal(t, c22Node{Name: "pid-reused-observer", BindErr: "unavailable", Unpublished: true, PrepareClass: vm.DRWADeterministic,
		Committed: true, Root: validator.Root}, reused)
	for _, kept := range []c22Node{unpublished, foreign} {
		assert.Equal(t, c22Node{Name: kept.Name, Bound: true, Observed: 1, PrepareErr: "unavailable", PrepareClass: vm.DRWADeterministic,
			Terminal: true}, kept)
	}
	// The ordinary package's observer is not bound: no observation, no
	// hold, no terminal observer, and it commits the validator's root.
	assert.Equal(t, c22Node{Name: "ordinary-observer", BindErr: "unavailable", Unpublished: true, PrepareClass: vm.DRWADeterministic,
		Committed: true, Root: validator.Root}, ordinary)
	assert.Equal(t, c22Node{Name: "writable-release-observer", Bound: true, Observed: 1, PrepareErr: "unavailable", PrepareClass: vm.DRWADeterministic,
		Terminal: true}, writable)
	assert.Equal(t, c22Node{Name: "release-absent-observer", Bound: true, Observed: 1, PrepareErr: "unavailable", PrepareClass: vm.DRWANodeLocal,
		Terminal: true}, absent)
}
