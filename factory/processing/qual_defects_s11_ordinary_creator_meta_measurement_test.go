package processing

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	sc "github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	accountFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type s11MetaWork struct {
	accountReads, accountReadBytes, accountWrites, accountWriteBytes uint64
	dataReads, dataReadBytes, dataWrites, dataWriteBytes             uint64
	backingReads, backingReadBytes, backingWrites, backingWriteBytes uint64
}

// A forwarding native observer; it neither installs DRWA nor changes the
// account, data-trie, storage or transaction processor semantics.
type s11MetaMeter struct {
	state.StateAccessesCollector
	mu     sync.Mutex
	active bool
	work   s11MetaWork
}

func (m *s11MetaMeter) count(f func(*s11MetaWork)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		f(&m.work)
	}
}

func (m *s11MetaMeter) AddStateAccess(a *sc.StateAccess) {
	m.StateAccessesCollector.AddStateAccess(a)
	m.count(func(w *s11MetaWork) {
		if a.Operation != sc.GetDataTrieValue {
			n := uint64(len(a.MainTrieKey) + len(a.MainTrieVal))
			switch a.Type {
			case sc.Read:
				w.accountReads++
				w.accountReadBytes += n
			case sc.Write:
				w.accountWrites++
				w.accountWriteBytes += n
			}
		}
		for _, d := range a.DataTrieChanges {
			n := uint64(len(d.Key) + len(d.Val))
			switch d.Type {
			case sc.Read:
				w.dataReads++
				w.dataReadBytes += n
			case sc.Write:
				w.dataWrites++
				w.dataWriteBytes += n
			}
		}
	})
}

func (m *s11MetaMeter) IsInterfaceNil() bool { return m == nil }

func s11MetaCPU(t *testing.T) int64 {
	t.Helper()
	var ru syscall.Rusage
	require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &ru))
	return ru.Utime.Nano() + ru.Stime.Nano()
}

func (m *s11MetaMeter) measure(t *testing.T, family string, balanced bool, phase, path string, run func()) s11MetaWork {
	t.Helper()
	m.mu.Lock()
	require.False(t, m.active)
	m.work, m.active = s11MetaWork{}, true
	m.mu.Unlock()
	cpu, at := s11MetaCPU(t), time.Now()
	run()
	elapsed, processor := time.Since(at).Nanoseconds(), s11MetaCPU(t)-cpu
	m.mu.Lock()
	w := m.work
	m.active = false
	m.mu.Unlock()
	require.GreaterOrEqual(t, elapsed, int64(0))
	require.GreaterOrEqual(t, processor, int64(0))
	t.Logf("S11META_WORK\t%s\t%t\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d",
		family, balanced, phase, path, w.accountReads, w.accountReadBytes, w.accountWrites, w.accountWriteBytes,
		w.dataReads, w.dataReadBytes, w.dataWrites, w.dataWriteBytes, w.backingReads, w.backingReadBytes, w.backingWrites, w.backingWriteBytes, elapsed, processor)
	return w
}

func s11MetaStore(t *testing.T, balanced bool) (*state.AccountsDB, *testscommon.MemDbMock, *s11MetaMeter) {
	t.Helper()
	backing := testscommon.NewMemDbMock()
	m := &s11MetaMeter{StateAccessesCollector: stateDisabled.NewDisabledStateAccessesCollector()}
	flags := qualLanetP43Flags()
	flags.AddActiveFlags(common.FixDataTrieLeafValidationFlag)
	if balanced {
		flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
	}
	require.Equal(t, balanced, flags.IsFlagEnabled(common.AutoBalanceDataTriesFlag))
	require.True(t, flags.IsFlagEnabled(common.FixDataTrieLeafValidationFlag))
	codec, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	get := func(key []byte) ([]byte, error) {
		raw, err := backing.Get(key)
		m.count(func(w *s11MetaWork) { w.backingReads++; w.backingReadBytes += uint64(len(key) + len(raw)) })
		return raw, err
	}
	put := func(key, raw []byte) error {
		err := backing.Put(key, raw)
		m.count(func(w *s11MetaWork) { w.backingWrites++; w.backingWriteBytes += uint64(len(key) + len(raw)) })
		return err
	}
	storage := &storageManager.StorageManagerStub{GetCalled: get, GetFromCurrentEpochCalled: get, PutCalled: put,
		GetStateStatsHandlerCalled: backing.GetStateStatsHandler, GetIdentifierCalled: backing.GetIdentifier}
	tr, err := trie.NewTrie(storage, codec, hash, flags, 5)
	require.NoError(t, err)
	creator, err := accountFactory.NewAccountCreator(accountFactory.ArgsAccountCreator{Hasher: hash, Marshaller: codec,
		EnableEpochsHandler: flags, StateAccessesCollector: m})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hash, Marshaller: codec, AccountFactory: creator,
		StateAccessesCollector: m, StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(),
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), AddressConverter: testscommon.NewPubkeyConverterMock(32)})
	require.NoError(t, err)
	return db, backing, m
}

func s11MetaLive(t *testing.T, db *state.AccountsDB, backing *testscommon.MemDbMock, root []byte, family string, balanced bool) {
	t.Helper()
	tries, err := db.RecreateAllTries(root)
	require.NoError(t, err)
	require.NotEmpty(t, tries)
	seen := make(map[string][]byte)
	var liveBytes uint64
	for _, tr := range tries {
		hashes, e := tr.GetAllHashes()
		require.NoError(t, e)
		for _, h := range hashes {
			raw, e := tr.GetSerializedNode(h)
			require.NoError(t, e)
			require.NotEmpty(t, raw)
			if old, ok := seen[string(h)]; ok {
				require.Equal(t, old, raw)
				continue
			}
			seen[string(h)] = bytes.Clone(raw)
			liveBytes += uint64(len(raw) + len(h))
		}
	}
	require.NotEmpty(t, seen)
	var nodes, retained uint64
	backing.RangeKeys(func(key, raw []byte) bool { nodes++; retained += uint64(len(key) + len(raw)); return true })
	require.GreaterOrEqual(t, nodes, uint64(len(seen)))
	require.GreaterOrEqual(t, retained, liveBytes)
	actual, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, actual)
	require.Zero(t, db.JournalLen())
	t.Logf("S11META_LIVE\t%s\t%t\t%d\t%d\t%d\t%d", family, balanced, len(seen), liveBytes, nodes, retained)
}

// The installed ordinary system VM and transaction processor, distinct from
// the shard application baseline. No DRWA owner, regulated token, protected
// route or result consumption is part of this root. The raw VM observation
// overlaps the processor's work and must not be added to it as another phase.
func TestQualDefectsS11OrdinaryCreatorMetaMeasurement(t *testing.T) {
	families := []struct{ name, typeName string }{
		{"NFT", core.NonFungibleESDTv2}, {"SFT", core.SemiFungibleESDT}, {"META", core.MetaESDT},
		{"DNFT", core.DynamicNFTESDT}, {"DSFT", core.DynamicSFTESDT}, {"DMETA", core.DynamicMetaESDT},
	}
	for _, balanced := range []bool{false, true} {
		for _, family := range families {
			t.Run(fmt.Sprintf("%s/balanced=%t", family.name, balanced), func(t *testing.T) {
				db, backing, meter := s11MetaStore(t, balanced)
				owner, creator, successor := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
				token := []byte(qualSP235Token(false, family.name))
				codec := &marshal.GogoProtoMarshalizer{}
				previous := &systemSmartContracts.ESDTDataV2{OwnerAddress: owner, TokenName: []byte("Token" + family.name),
					TickerName: token[:len(token)-7], TokenType: []byte(family.typeName),
					CanAddSpecialRoles: true, CanTransferNFTCreateRole: true, MintedValue: big.NewInt(0), BurntValue: big.NewInt(0),
					SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: creator, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn)}}}}
				before, err := codec.Marshal(previous)
				require.NoError(t, err)
				next := *previous
				next.SpecialRoles = []*systemSmartContracts.ESDTRoles{
					{Address: creator, Roles: [][]byte{[]byte(core.ESDTRoleNFTBurn)}},
					{Address: successor, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate)}},
				}
				want, err := codec.Marshal(&next)
				require.NoError(t, err)
				require.NotEqual(t, before, want)
				sentinelKey, sentinel := []byte("fixture/ordinary-retained"), []byte("ordinary retained bytes")
				a, err := db.LoadAccount(core.ESDTSCAddress)
				require.NoError(t, err)
				contract := a.(state.UserAccountHandler)
				require.NoError(t, contract.SaveKeyValue(sentinelKey, sentinel))
				require.NoError(t, contract.SaveKeyValue(token, before))
				require.NoError(t, db.SaveAccount(contract))
				root, err := db.Commit()
				require.NoError(t, err)
				read := func(expected []byte) {
					account, readErr := db.GetExistingAccount(core.ESDTSCAddress)
					require.NoError(t, readErr)
					v, _, readErr := account.(state.UserAccountHandler).RetrieveValue(token)
					require.NoError(t, readErr)
					require.Equal(t, expected, v)
					v, _, readErr = account.(state.UserAccountHandler).RetrieveValue(sentinelKey)
					require.NoError(t, readErr)
					require.Equal(t, sentinel, v)
				}
				flags := qualLanetP43Flags()
				node := qualLanetP43MetaNodeWith(t, false, db, flags)
				require.Nil(t, node.owner)
				checkRoot := func(expected []byte, j int) {
					actual, e := db.RootHash()
					require.NoError(t, e)
					require.Equal(t, expected, actual)
					require.Equal(t, j, db.JournalLen())
				}
				checkRoot(root, 0)
				read(before)
				call := func() *vmcommon.ContractCallInput {
					return qualSP225ESDTCall("transferNFTCreateRole", token, creator, successor)
				}
				refusal := call()
				refusal.CallerAddr = successor // ordinary non-owner in retained property matrix
				rejected, err := node.system.RunSmartContractCall(refusal)
				require.NoError(t, err)
				require.Equal(t, &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "can be called by owner only", GasRefund: big.NewInt(0)}, rejected)
				checkRoot(root, 0)
				read(before)

				var output *vmcommon.VMOutput
				input := call()
				vmWork := meter.measure(t, family.name, balanced, "ordinary-vm-observation", "systemVM.RunSmartContractCall/ESDT.transferNFTCreateRole", func() {
					var e error
					output, e = node.system.RunSmartContractCall(input)
					require.NoError(t, e)
				})
				require.NotNil(t, output)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
				require.Empty(t, output.ReturnMessage)
				require.Empty(t, output.Logs)
				require.Empty(t, output.ReturnData)
				require.Positive(t, vmWork.dataReads)
				require.Zero(t, vmWork.accountWrites+vmWork.dataWrites+vmWork.backingWrites)
				require.Equal(t, input.GasProvided-qualLanetP43Schedule()["MetaChainSystemSCsCost"]["ESDTOperations"], output.GasRemaining)
				meta := output.OutputAccounts[string(core.ESDTSCAddress)]
				require.NotNil(t, meta)
				require.Equal(t, map[string]*vmcommon.StorageUpdate{string(token): {Offset: token, Data: want}}, meta.StorageUpdates)
				message := []byte(core.BuiltInFunctionESDTNFTCreateRoleTransfer + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(successor))
				to := output.OutputAccounts[string(creator)]
				require.NotNil(t, to)
				require.Equal(t, creator, to.Address)
				require.Len(t, to.OutputTransfers, 1)
				transfer := to.OutputTransfers[0]
				require.Equal(t, message, transfer.Data)
				require.Equal(t, big.NewInt(0), transfer.Value)
				require.Zero(t, transfer.GasLimit)
				var emitted int
				for _, out := range output.OutputAccounts {
					emitted += len(out.OutputTransfers)
				}
				require.Equal(t, 1, emitted)
				t.Logf("S11META_VM\t%s\t%t\t%d\t%d\t%d\t%d\t%d", family.name, balanced, input.GasProvided, output.GasRemaining, len(want), len(transfer.Data), emitted)
				checkRoot(root, 0)
				read(before)

				process, recorder := qualLanetP43MetaTxs(t, node)
				tx := qualLanetP43TxOf(call(), 0)
				require.Equal(t, owner, tx.SndAddr)
				processorWork := meter.measure(t, family.name, balanced, "ordinary-transaction", "MetaTxProcessor.ProcessTransaction/SmartContractProcessorV2", func() {
					code, processErr := process(tx)
					require.NoError(t, processErr)
					require.Equal(t, vmcommon.Ok, code)
				})
				require.Positive(t, processorWork.dataReads)
				require.Positive(t, processorWork.dataWrites)
				require.Positive(t, processorWork.accountWrites)
				read(want)
				after, err := db.RootHash()
				require.NoError(t, err)
				require.NotEqual(t, root, after)
				require.Positive(t, db.JournalLen())
				matches := 0
				for i, result := range recorder.results {
					scr, ok := result.(*smartContractResult.SmartContractResult)
					require.True(t, ok, "actual native intermediate handler")
					raw, e := scr.Marshal()
					require.NoError(t, e)
					require.Equal(t, scr.Size(), len(raw))
					if bytes.HasPrefix(scr.Data, []byte(core.BuiltInFunctionESDTNFTCreateRoleTransfer)) {
						matches++
						require.Equal(t, message, scr.Data)
						require.Equal(t, creator, scr.RcvAddr)
						require.Equal(t, core.ESDTSCAddress, scr.SndAddr)
						require.Equal(t, big.NewInt(0), scr.Value)
					}
					t.Logf("S11META_SCR\t%s\t%t\t%d\t%d\t%d\t%d\t%d\t%d", family.name, balanced, i, len(raw), len(scr.Data), scr.GasLimit, scr.GasPrice, len(recorder.logs))
				}
				require.Equal(t, 1, matches, "exactly one native role transfer was emitted")
				t.Logf("S11META_TX\t%s\t%t\t%d\t%d\t%d\t%d", family.name, balanced, tx.GasLimit, tx.GasPrice, len(recorder.results), len(recorder.logs))
				commitWork := meter.measure(t, family.name, balanced, "ordinary-persistence", "AccountsDB.Commit", func() {
					committed, e := db.Commit()
					require.NoError(t, e)
					require.Equal(t, after, committed)
				})
				require.Positive(t, commitWork.backingWrites)
				checkRoot(after, 0)
				read(want)
				s11MetaLive(t, db, backing, after, family.name, balanced)
			})
		}
	}
}
