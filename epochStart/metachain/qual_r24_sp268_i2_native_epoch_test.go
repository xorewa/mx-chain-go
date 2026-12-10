package metachain

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/stakingcommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic membership supplier only; no positive admission or
// real appointment. Both nodes use the real native VM and account adapters.
type r24I2EpochClassifier struct {
	user, peer state.AccountsAdapter
}

var r24I2EpochToken = []byte("REGUL-123abc")

func (c *r24I2EpochClassifier) ValidateAccounts(user, peer state.AccountsAdapter) error {
	c.user, c.peer = user, peer
	return nil
}

func (c *r24I2EpochClassifier) WithTokenClassification(_ state.AccountsAdapter, token []byte,
	execute func(bool) (*vmcommon.VMOutput, error)) (*vmcommon.VMOutput, error) {
	return execute(bytes.Equal(token, r24I2EpochToken))
}

func (c *r24I2EpochClassifier) IsInterfaceNil() bool { return c == nil }

type r24I2EpochWorld struct {
	p           *systemSCProcessor
	args        ArgsNewEpochStartSystemSCProcessing
	container   vm.SystemSCContainer
	tokenRecord []byte
}

func r24I2NewEpochWorld(t *testing.T, classified bool) *r24I2EpochWorld {
	t.Helper()
	var classifier vm.DRWATokenClassifier
	if classified {
		classifier = &r24I2EpochClassifier{}
	}
	args, container := createFullArgumentsForSystemSCProcessing(config.EnableEpochs{
		ESDTEnableEpoch:              1,
		SwitchJailWaitingEnableEpoch: 1,
		StakingV2EnableEpoch:         1,
	}, testscommon.CreateMemUnit(), classifier)
	require.NotNil(t, args.SystemVM)
	if classified {
		c := classifier.(*r24I2EpochClassifier)
		require.Same(t, args.UserAccountsDB, c.user)
		require.Same(t, args.PeerAccountsDB, c.peer)
	}
	args.EpochNotifier.CheckEpoch(&block.MetaBlock{Epoch: 1})
	p, err := NewSystemSCProcessor(args)
	require.NoError(t, err)
	// A separate, retained synthetic regulated-token record; the tested
	// epoch operations do not address it and must not alter it.
	raw, err := args.Marshalizer.Marshal(&systemSmartContracts.ESDTDataV2{
		TokenName: []byte("RegulatedWitness"), TickerName: []byte("REGUL"),
		TokenType: []byte(core.FungibleESDT), OwnerAddress: bytes.Repeat([]byte{7}, 32),
	})
	require.NoError(t, err)
	acc := stakingcommon.LoadUserAccount(args.UserAccountsDB, vm.ESDTSCAddress)
	require.NoError(t, acc.SaveKeyValue(r24I2EpochToken, raw))
	require.NoError(t, args.UserAccountsDB.SaveAccount(acc))
	_, err = args.UserAccountsDB.Commit()
	require.NoError(t, err)
	return &r24I2EpochWorld{p: p, args: args, container: container, tokenRecord: raw}
}

func (w *r24I2EpochWorld) finish(t *testing.T) [][]byte {
	t.Helper()
	acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, vm.ESDTSCAddress)
	retained, _, err := acc.RetrieveValue(r24I2EpochToken)
	require.NoError(t, err)
	require.Equal(t, w.tokenRecord, retained)
	u, err := w.args.UserAccountsDB.Commit()
	require.NoError(t, err)
	p, err := w.args.PeerAccountsDB.Commit()
	require.NoError(t, err)
	return [][]byte{u, p}
}

func TestQualR24SP268I2NativeEpochOperations(t *testing.T) {
	type action func(*testing.T, *r24I2EpochWorld) any
	owner := bytes.Repeat([]byte{3}, 32)
	key := []byte("synthetic-bls-key")
	cases := []struct {
		name string
		run  action
	}{
		{"pause_unpause", func(t *testing.T, w *r24I2EpochWorld) any {
			for _, value := range []bool{true, false} {
				require.NoError(t, w.p.ToggleUnStakeUnBond(value))
				acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, vm.ValidatorSCAddress)
				observed, _, err := acc.RetrieveValue([]byte("unStakeUnBondPause"))
				require.NoError(t, err)
				expected := byte(0)
				if value {
					expected = 1
				}
				require.Equal(t, []byte{expected}, observed)
			}
			return nil
		}},
		{"esdt_config", func(t *testing.T, w *r24I2EpochWorld) any {
			before, err := w.p.extractConfigFromESDTContract()
			require.NoError(t, err)
			require.Len(t, before, 4)
			require.NoError(t, w.p.changeESDTOwner(before))
			after, err := w.p.extractConfigFromESDTContract()
			require.NoError(t, err)
			require.Equal(t, w.args.ESDTOwnerAddressBytes, after[0])
			require.Equal(t, before[1:], after[1:])
			return after
		}},
		{"delegation_init", func(t *testing.T, w *r24I2EpochWorld) any {
			require.NoError(t, w.p.initDelegationSystemSC())
			acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, vm.DelegationManagerSCAddress)
			require.NotEmpty(t, acc.GetCodeHash())
			return acc.GetCodeHash()
		}},
		{"governance_update", func(t *testing.T, w *r24I2EpochWorld) any {
			require.NoError(t, w.p.updateToGovernanceV2())
			return nil
		}},
		{"node_limits", func(t *testing.T, w *r24I2EpochWorld) any {
			max, err := w.p.setMaxNumberOfNodes(8)
			require.NoError(t, err)
			require.Equal(t, uint32(5), max)
			require.NoError(t, w.p.setMinNumberOfNodes(1))
			return max
		}},
		{"empty_queue", func(t *testing.T, w *r24I2EpochWorld) any {
			require.NoError(t, w.p.resetLastUnJailed())
			require.NoError(t, w.p.cleanAdditionalQueue())
			info := state.NewShardValidatorsInfoMap()
			require.NoError(t, w.p.stakeNodesFromQueue(info, 1, 1, common.NewList))
			require.Empty(t, info.GetAllValidatorsInfo())
			w.args.EpochNotifier.CheckEpoch(&block.MetaBlock{Epoch: 444})
			require.NoError(t, w.p.unStakeAllNodesFromQueue())
			return nil
		}},
		{"stake_owner_data", func(t *testing.T, w *r24I2EpochWorld) any {
			doStake(t, w.args.SystemVM, w.args.UserAccountsDB, owner, big.NewInt(1500), key)
			require.NoError(t, w.p.callSetOwnersOnAddresses([][]byte{key, owner}))
			sdp := w.args.StakingDataProvider.(*stakingDataProvider)
			found, err := sdp.GetBlsKeyOwner(key)
			require.NoError(t, err)
			require.Equal(t, string(owner), found)
			data, err := sdp.getOwnerInfoFromSC(found)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(500), data.topUpValue)
			require.Equal(t, big.NewInt(1500), data.totalStakedValue)
			require.Equal(t, [][]byte{key}, data.blsKeys)
			require.NoError(t, w.p.unStakeOneNode(key, 1))
			return data
		}},
		{"swap_jailed_waiting", func(t *testing.T, w *r24I2EpochWorld) any {
			jailed := []byte("jailedPubKey0")
			waiting := []byte("waitingPubKey")
			prepareStakingContractWithData(w.args.UserAccountsDB, jailed, waiting, w.args.Marshalizer, owner, owner)
			acc, err := w.args.PeerAccountsDB.LoadAccount(jailed)
			require.NoError(t, err)
			require.NoError(t, w.args.PeerAccountsDB.SaveAccount(acc))
			info := state.NewShardValidatorsInfoMap()
			require.NoError(t, info.Add(createValidatorInfo(jailed, common.JailedList, common.JailedList, 0, owner)))
			require.NoError(t, info.Add(createValidatorInfo(waiting, common.WaitingList, common.WaitingList, 0, owner)))
			require.NoError(t, w.p.swapJailedWithWaiting(info))
			require.Equal(t, string(common.NewList), info.GetValidator(waiting).GetList())
			return info.GetValidator(waiting).GetList()
		}},
		{"update_delegation", func(t *testing.T, w *r24I2EpochWorld) any {
			addr := generateSecondDelegationAddress()
			contract, err := w.container.Get(vm.FirstDelegationSCAddress)
			require.NoError(t, err)
			require.NoError(t, w.container.Add(addr, contract))
			addDelegationData(w.args.UserAccountsDB, addr, [][]byte{key}, w.args.Marshalizer)
			_, err = w.args.UserAccountsDB.Commit()
			require.NoError(t, err)
			require.NoError(t, w.p.updateDelegationContracts(map[string][][]byte{string(addr): {key}}))
			acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, addr)
			raw, _, err := acc.RetrieveValue([]byte("delegationStatus"))
			require.NoError(t, err)
			var status systemSmartContracts.DelegationContractStatus
			require.NoError(t, w.args.Marshalizer.Unmarshal(&status, raw))
			require.Empty(t, status.StakedKeys)
			require.Len(t, status.UnStakedKeys, 1)
			require.Equal(t, key, status.UnStakedKeys[0].BLSKey)
			return raw
		}},
		{"queue_delegation_unstake", func(t *testing.T, w *r24I2EpochWorld) any {
			addr := generateSecondDelegationAddress()
			contract, err := w.container.Get(vm.FirstDelegationSCAddress)
			require.NoError(t, err)
			require.NoError(t, w.container.Add(addr, contract))
			waiting := []byte("waitingPubKey")
			prepareStakingContractWithData(w.args.UserAccountsDB, key, waiting, w.args.Marshalizer, addr, addr)
			addDelegationData(w.args.UserAccountsDB, addr, [][]byte{key, waiting}, w.args.Marshalizer)
			_, err = w.args.UserAccountsDB.Commit()
			require.NoError(t, err)
			w.args.EpochNotifier.CheckEpoch(&block.MetaBlock{Epoch: 444})
			require.NoError(t, w.p.unStakeAllNodesFromQueue())
			acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, addr)
			raw, _, err := acc.RetrieveValue([]byte("delegationStatus"))
			require.NoError(t, err)
			var status systemSmartContracts.DelegationContractStatus
			require.NoError(t, w.args.Marshalizer.Unmarshal(&status, raw))
			require.Len(t, status.StakedKeys, 1)
			require.Equal(t, key, status.StakedKeys[0].BLSKey)
			require.Len(t, status.UnStakedKeys, 1)
			require.Equal(t, waiting, status.UnStakedKeys[0].BLSKey)
			return raw
		}},
		{"delegation_owner_merge_claim", func(t *testing.T, w *r24I2EpochWorld) any {
			require.NoError(t, w.p.initDelegationSystemSC())
			ownerAcc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, owner)
			require.NoError(t, ownerAcc.AddToBalance(big.NewInt(1000000)))
			require.NoError(t, w.args.UserAccountsDB.SaveAccount(ownerAcc))
			doStake(t, w.args.SystemVM, w.args.UserAccountsDB, owner, big.NewInt(1500), key)
			call := func(function string, value *big.Int, arguments ...[]byte) *vmcommon.VMOutput {
				t.Helper()
				out, err := w.args.SystemVM.RunSmartContractCall(&vmcommon.ContractCallInput{
					VMInput:       vmcommon.VMInput{CallerAddr: owner, Arguments: arguments, CallValue: value, GasProvided: 1000000000},
					RecipientAddr: vm.DelegationManagerSCAddress, Function: function,
				})
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, out.ReturnCode, out.ReturnMessage)
				require.NoError(t, w.p.processSCOutputAccounts(out))
				return out
			}
			created := call("createNewDelegationContract", big.NewInt(1000), []byte{0}, []byte{10})
			require.Len(t, created.ReturnData, 1)
			addr := created.ReturnData[0]
			require.Len(t, addr, 32)
			// Existing epoch fixtures register the native delegation code
			// for the address that the successful deployment returned.
			contract, err := w.container.Get(vm.FirstDelegationSCAddress)
			require.NoError(t, err)
			require.NoError(t, w.container.Add(addr, contract))
			call("mergeValidatorToDelegationSameOwner", big.NewInt(0), addr)
			claimed := call("claimMulti", big.NewInt(0), addr)
			require.NotNil(t, claimed)
			acc := stakingcommon.LoadUserAccount(w.args.UserAccountsDB, addr)
			raw, _, err := acc.RetrieveValue([]byte("delegationStatus"))
			require.NoError(t, err)
			var status systemSmartContracts.DelegationContractStatus
			require.NoError(t, w.args.Marshalizer.Unmarshal(&status, raw))
			require.Len(t, status.StakedKeys, 1)
			require.Equal(t, key, status.StakedKeys[0].BLSKey)
			return raw
		}},
		{"delegation_rewards", func(t *testing.T, w *r24I2EpochWorld) any {
			addr := generateSecondDelegationAddress()
			contract, err := w.container.Get(vm.FirstDelegationSCAddress)
			require.NoError(t, err)
			require.NoError(t, w.container.Add(addr, contract))
			require.NoError(t, w.p.executeRewardTx(&rewardTx.RewardTx{RcvAddr: addr, Value: big.NewInt(100)}))
			out, err := w.args.SystemVM.RunSmartContractCall(&vmcommon.ContractCallInput{
				VMInput:       vmcommon.VMInput{CallerAddr: vm.EndOfEpochAddress, Arguments: [][]byte{{}}, CallValue: big.NewInt(0), GasProvided: 1000000},
				RecipientAddr: addr, Function: "getRewardData",
			})
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			require.Len(t, out.ReturnData, 3)
			require.Equal(t, big.NewInt(100).Bytes(), out.ReturnData[0])
			return out.ReturnData
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			native := r24I2NewEpochWorld(t, false)
			classified := r24I2NewEpochWorld(t, true)
			want := tc.run(t, native)
			got := tc.run(t, classified)
			require.Equal(t, want, got, fmt.Sprintf("native outcome for %s", tc.name))
			require.Equal(t, native.finish(t), classified.finish(t), "native user and peer roots")
		})
	}
}
