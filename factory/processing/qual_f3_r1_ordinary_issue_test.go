package processing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/state"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// Both worlds have the existing DRWA-enabled metachain and shard processing
// fixtures. The only changed input to the finality owner is R1 capacity.
// This is the ordinary issue/initial-supply differential at the processor
// boundary, not block capacity, native consensus, or a joined node startup.
func TestQualF3R1OrdinaryIssueDifferential(t *testing.T) {
	profile, err := toml.LoadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	require.Equal(t, true, profile.Get("DRWASyntheticLifecycle.ClassifiedSyntheticQualification"))
	native, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	entries, err := drwa.MetaLinkWindowEntries(uint64(profile.Get("DRWASyntheticLifecycle.MaxCertificateValidityMilliseconds").(int64)), native.GeneralSettings.ChainParametersByEpoch)
	require.NoError(t, err)
	without, with := qualLanetP43MetaNode(t, true), qualLanetP43MetaNode(t, true)
	// The fixture stores the actual DRWA genesis state. Use the same rooted
	// parent header and native serialization in the two worlds.
	initial, err := without.user.RootHash()
	require.NoError(t, err)
	other, err := with.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, initial, other)
	mar, hasher := with.pcf.coreData.InternalMarshalizer(), with.pcf.coreData.Hasher()
	parent := &block.MetaBlockV3{LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{RootHash: initial}}}}
	parentHash, err := core.CalculateHash(mar, hasher, parent)
	require.NoError(t, err)
	header := &block.MetaBlockV3{Nonce: 1, PrevHash: parentHash}
	headerHash, err := core.CalculateHash(mar, hasher, header)
	require.NoError(t, err)
	for _, x := range []struct {
		node  *qualSP225Node
		slots uint64
	}{{without, 0}, {with, entries}} {
		pcf := x.node.pcf
		exclusions, exclusionErr := common.NewConfiguredRoundExclusionHandler(&pcf.config)
		require.NoError(t, exclusionErr)
		owner, ownerErr := drwa.NewFinalityImport(drwa.ArgsFinalityImport{
			Accounts: x.node.user, Marshaller: mar, Hasher: hasher,
			SelfShardID: core.MetachainShardId, MetaLinkEntries: x.slots,
			Source: &drwaFinalityEvidence{}, Validator: &processMocks.HeaderValidatorMock{},
			// No previous business records or proofs are presented by this
			// ordinary scenario. Unexpected proof use must fail.
			Proofs: &consensusMock.HeaderSigVerifierMock{VerifyHeaderProofCalled: func(data.HeaderProofHandler) error {
				return errors.New("unexpected proof in ordinary issue differential")
			}},
			Integrity:  pcf.bootstrapComponents.HeaderIntegrityVerifier(),
			Exclusions: exclusions, MaxRecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		})
		require.NoError(t, ownerErr)
		require.NoError(t, x.node.owner.BeginExecution())
		require.NoError(t, owner.BeginBlock(header, headerHash))
		t.Cleanup(func() { owner.EndBlock(false) })
	}

	key := binary.BigEndian.AppendUint64([]byte(core.ProtectedKeyPrefix+"DRWA@metaLinkR1@"), 0)
	readSlot := func(n *qualSP225Node) []byte {
		t.Helper()
		a, readErr := n.user.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, readErr)
		value, _, readErr := a.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, readErr)
		return value
	}
	require.Empty(t, readSlot(without))
	require.Equal(t, append(binary.BigEndian.AppendUint64(nil, 0), parentHash...), readSlot(with))

	issuer := bytes.Repeat([]byte{1}, 32)
	want, got := qualLanetP43IssueOnTheMetachain(t, without, issuer), qualLanetP43IssueOnTheMetachain(t, with, issuer)
	require.Equal(t, want.results, got.results)
	require.Equal(t, want.logs, got.logs)
	wantSupply, gotSupply := qualLanetP43InitialSupply(t, want), qualLanetP43InitialSupply(t, got)
	require.Equal(t, wantSupply, gotSupply)

	// Deliver the actual emitted initial-supply result to the corresponding
	// DRWA-enabled shard processor (not a synthetic balance credit).
	shardWithout, shardWith := qualLanetP43ShardNode(t, true), qualLanetP43ShardNode(t, true)
	s1, err := shardWithout.store.RootHash()
	require.NoError(t, err)
	s2, err := shardWith.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, s1, s2)
	consume := func(n *qualSP222Shard, supply *smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error, *qualLanetP43Recorder) {
		t.Helper()
		contracts, _, recorder := qualLanetP43SCProcessor(t, n.store, n.hook, n.builtIns, containers.NewVirtualMachinesContainer(), n.pcf.bootstrapComponents.ShardCoordinator(), n.pcf.gasSchedule)
		code, processErr := contracts.ProcessSmartContractResult(supply)
		return code, processErr, recorder
	}
	wantCode, wantErr, wantOut := consume(shardWithout, wantSupply)
	gotCode, gotErr, gotOut := consume(shardWith, gotSupply)
	require.NoError(t, wantErr)
	require.NoError(t, gotErr)
	require.Equal(t, wantCode, gotCode)
	require.Equal(t, wantOut.results, gotOut.results)
	require.Equal(t, wantOut.logs, gotOut.logs)
	shardRootWithout, err := shardWithout.store.Commit()
	require.NoError(t, err)
	shardRootWith, err := shardWith.store.Commit()
	require.NoError(t, err)
	require.Equal(t, shardRootWithout, shardRootWith)
	require.NotEqual(t, s1, shardRootWithout)
	require.NoError(t, shardWithout.handler.Committed())
	require.NoError(t, shardWith.handler.Committed())

	rootWithout, err := without.user.Commit()
	require.NoError(t, err)
	rootWith, err := with.user.Commit()
	require.NoError(t, err)
	require.NotEqual(t, rootWithout, rootWith)
	require.Equal(t, append(binary.BigEndian.AppendUint64(nil, 0), parentHash...), readSlot(with))
	// Compare complete state after removing exactly the one test-observed R1
	// slot in the disposable comparison store. Production state is untouched.
	a, err := with.user.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue(key, nil))
	require.NoError(t, with.user.SaveAccount(a))
	projected, err := with.user.Commit()
	require.NoError(t, err)
	require.Equal(t, rootWithout, projected, "all non-R1 state, including fee/nonce/balance effects")
}
