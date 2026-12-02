package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// The localnet dry run of 1 December 2026 (node 2266bba894, package a3):
// the programme enrolment of the genesis-appointed scope owner, sent from
// execution shard 0 to the ESDT system contract, was notarised in metachain
// block 43 and every metachain node failed that block with "DRWA system
// operation refused" and stopped (drwaExecutionFailure).
//
// The cause, measured on this world: the metachain's smart-contract
// processor carries the factory's account deletion guard
// (blockProcessorCreator.go, nativeDRWAAccountDeletionGuard) and consults it
// after every successful VM output (scProcessor.deleteAccounts). Inside the
// lease-bound enrolment the registration candidate holds its registry
// exclusively (executeRegistrationOwned), the guard's read of it was refused
// with ErrExecutionBusy (registrationCandidate.WithDRWAAccountProtection) and
// the System-SC context retained that as the execution failure
// (drwaPublicCall.go, WithDRWAAccountDeletion), returned for the transaction
// at the end of the native call (WithDRWANativeCall). The earlier tests
// built their processor without the guard.
//
// The world here: a metachain node whose DRWA owners are built and installed
// by the production factory (Lane H's lease world, whose processor now
// carries the factory's guard), given the synthetic-lifecycle inputs of the
// dry-run package a3's [DRWASyntheticLifecycle] section (test inputs, no
// adopted value), with a genesis that commits the sender's appointment
// through the genesis operation. The enrolment is signed by that owner, an
// account of an execution shard, with exactly the enrolment price as the gas
// the call gets (as on the localnet), checked by the real intercepted
// transaction, pooled with its receipt and processed as a miniblock from the
// owner's shard by the real transaction preprocessor, the metachain
// transaction processor and processor version 2.
//
// Expected, and asserted: the transaction is processed (no processing error,
// the miniblock goes on), it succeeds, both purpose heads are installed, and
// the System VM retains no execution failure.
func TestQualSP238EnrolmentFromAnExecutionShardOnTheFactoryWiredMetachain(t *testing.T) {
	keys := signing.NewKeyGenerator(ed25519.NewEd25519())
	key, public := keys.GeneratePair()
	owner, err := public.ToByteArray()
	require.NoError(t, err)
	programme := []byte("f4-synthetic-programme")
	// The two role names the lease world's node is constructed with
	// (qualSP238HOwners); checked against the node below.
	admissionRole, independentRole := []byte("admission role of the test"), []byte("independent role of the test")
	admissionMembers, admissionKeys := drwaBuilders.Keys(0)
	independentMembers, independentKeys := drwaBuilders.Keys(1)
	admissionID, independentID := bytes.Repeat([]byte("A"), 32), bytes.Repeat([]byte("B"), 32)
	admission := drwaBuilders.SetBody(admissionID, 0, 3, admissionMembers, admissionRole, owner, programme)
	independent := drwaBuilders.SetBody(independentID, 1, 3, independentMembers, independentRole, owner, programme)
	commitment := bytes.Repeat([]byte{0xab}, 32)
	appointment := drwaBuilders.Frame([]byte("DRWA/INITIAL_PROGRAMME_APPOINTMENT/candidate1"), owner, programme, admission, independent, commitment)

	// The genesis operation commits the appointment, with the budget limits
	// and role names of the node.
	genesis := integrationtests.CreateInMemoryShardAccountsDB()
	limits := qualStageALimits()
	limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 100, 1<<20, 50
	limits.AdmissionRole, limits.IndependentRole, limits.Members = admissionRole, independentRole, 8
	evidence, err := drwa.DecodeInitialProgrammeEvidence(appointment, "synthetic", "pin", limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
	minimum := &config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 1 << 20}
	stage, err := drwa.PrepareInitialProgrammeGenesis(genesis, []drwa.InitialProgrammeEvidence{evidence}, limits, minimum,
		&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 0)
	require.NoError(t, err)
	require.NoError(t, stage())
	_, err = genesis.Commit()
	require.NoError(t, err)

	// SET: package a3's [DRWASyntheticLifecycle] values (PENDING DECISION
	// Q2/Q3; test inputs only).
	const enrolmentGas = 255404800
	w := qualSP238HLeaseNew(t, genesis, func(pcf *processComponentsFactory) {
		inputs := pcf.drwaRegistrationIngressInputs
		inputs.maxValidity = 596000
		inputs.intentGas, inputs.installGas, inputs.withdrawGas, inputs.cancelGas = 104173600, 194936000, 161289600, 98992000
		inputs.enrolGas, inputs.admitGas = enrolmentGas, 159765600
	})
	pcf := w.node.pcf
	require.Equal(t, admissionRole, pcf.drwaInitialProgrammeStartup.Limits.AdmissionRole)
	require.Equal(t, independentRole, pcf.drwaInitialProgrammeStartup.Limits.IndependentRole)
	require.True(t, vm.IsDRWALeaseOperation(vm.DRWAProgrammeEnrolmentFunction))
	// SET: the deployment identity, opened as in qualSP238RegisteringWith.
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	domain := identity.Domain()
	_, err = w.node.user.Commit()
	require.NoError(t, err)
	require.NoError(t, w.node.owner.BeginExecution())
	// SET: the metachain block in execution, as in qualSP238RegisteringWith.
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, _, err = qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)

	// BUILT as a party outside the node builds them: the two install-form
	// possession proofs, signed by members 0, 2 and 4 of each set.
	hash := func(data []byte) []byte { return w.source.Hasher.Compute(string(data)) }
	setHash := func(body []byte) []byte {
		return hash(drwaBuilders.Frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
	}
	possession := func(purpose string, role, id, version, body []byte) []byte {
		message := drwaBuilders.Frame([]byte("DRWA/INITIAL_PROGRAMME_AUTHORITY_INSTALL/candidate1"), domain, []byte(purpose), owner, programme,
			setHash(admission), setHash(independent), commitment, role, id, version, setHash(body),
			drwaBuilders.U64(qualSP238NotBefore), drwaBuilders.U64(qualSP238NotAfter))
		private := admissionKeys
		if purpose == "INSTALL_INITIAL_REGISTER_TOKEN" {
			private = independentKeys
		}
		return drwaBuilders.Envelope(hash, message, private, 0, 2, 4)
	}
	call := vm.DRWAProgrammeEnrolmentFunction + "@" + hex.EncodeToString(programme) + "@" + hex.EncodeToString(appointment) +
		"@" + hex.EncodeToString(possession("INSTALL_INITIAL_ADMISSION", admissionRole, admissionID, drwaBuilders.U64(0), admission)) +
		"@" + hex.EncodeToString(possession("INSTALL_INITIAL_REGISTER_TOKEN", independentRole, independentID, drwaBuilders.U64(1), independent))

	// The scope owner's original: an account of an execution shard; the
	// call gets exactly the enrolment price (this world's fee handler takes
	// one gas unit of the limit for the transaction itself).
	shard := w.shards.ComputeId(owner)
	require.NotEqual(t, core.MetachainShardId, shard)
	s := w.source
	tx := &transaction.Transaction{Nonce: 0, SndAddr: owner, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: big.NewInt(0),
		GasPrice: 1, GasLimit: enrolmentGas + 1, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
	message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = s.Signer.Sign(key, message)
	require.NoError(t, err)
	encoded, err := s.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := nativeValidation.NewInterceptedTransaction(encoded, s.ProtoMarshalizer, s.SignMarshalizer, s.Hasher, s.KeyGen, s.Signer,
		s.Converter, s.Coordinator, s.FeeHandler, s.VerifiedTransactions, s.ArgsParser, []byte(s.ChainID), false, s.TxSignHasher, s.VersionChecker,
		s.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	require.True(t, nativeValidation.RequiresDRWANativeValidationReceipt(intercepted.Transaction().(*transaction.Transaction)))
	w.pool.AddDataWithNativeValidationReceipt(intercepted.Hash(), intercepted.Transaction(), len(encoded),
		process.ShardCacherIdentifier(shard, core.MetachainShardId), intercepted.NativeValidationReceipt())

	last, err := w.process(&block.MiniBlock{SenderShardID: shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock,
		TxHashes: [][]byte{intercepted.Hash()}})
	require.NoError(t, err, "an enrolment is a transaction, never a processing error of its miniblock")
	require.Equal(t, 0, last, "the transaction is processed and the miniblock goes on")
	require.NoError(t, w.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError(), "no retained execution failure")
	seen := w.outcome()
	t.Logf("SP2-38_ENROLMENT_CROSS_SHARD outcome: %q", seen)
	for _, entry := range seen {
		require.False(t, strings.HasPrefix(entry, "signalError|"), "%q", entry)
	}
	completed := false
	for _, entry := range seen {
		completed = completed || strings.HasPrefix(entry, "completedTxEvent|")
	}
	require.True(t, completed, "%q", seen)

	// Both purpose heads of the owner's scope are the appointment's sets.
	account, err := w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(state.UserAccountHandler)
	scope := drwaBuilders.Scope(domain, owner, programme)
	for purpose, body := range map[string][]byte{"REGISTER_TOKEN_ADMISSION": admission, "REGISTER_TOKEN": independent} {
		head, record, _, _ := drwaBuilders.PurposeHead(hash, domain, scope, purpose, nil, body)
		value, _, readErr := system.RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@current@" + string(head)))
		require.NoError(t, readErr)
		require.Equal(t, record, value, purpose)
	}
}
