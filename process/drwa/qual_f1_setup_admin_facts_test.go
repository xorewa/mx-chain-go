package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	stateMocks "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
)

func TestQualF1MetaAdminRequiresCurrentPointerAndMatchingType(t *testing.T) {
	for _, name := range []string{"current", "absent", "stale", "different hash", "rebound type", "body missing", "body corrupt"} {
		t.Run(name, func(t *testing.T) {
			w := sp238AdminWorldNew(t, func(r *vm.DRWATokenAdminRecord, b *cebBody) {
				if name == "rebound type" {
					r.TokenType = []byte(core.SemiFungibleESDT)
					b.expectedTokenAdminStateHash = sp238AdminHash(b.token, b.epoch, r.Owner, string(r.TokenType), tokenAdminFlags(*r), b.tokenAdminRoleBindings, 3)
				}
			})
			key := append([]byte(currentLocalPointerPrefix), qualRecordFrame(w.token)...)
			switch name {
			case "absent":
				sp238Put(t, w.store, key, nil)
			case "stale":
				sp238Put(t, w.store, key, qualRecordFrame(binary.BigEndian.AppendUint64(nil, w.epoch+1), w.hash))
			case "different hash":
				sp238Put(t, w.store, key, qualRecordFrame(binary.BigEndian.AppendUint64(nil, w.epoch), sp226Hash([]byte("other CEB"))))
			case "body missing", "body corrupt":
				bodyKey := append([]byte(currentLocalBodyPrefix), qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, w.epoch))...)
				var value []byte
				if name == "body corrupt" {
					value = []byte("changed body")
				}
				sp238Put(t, w.store, bodyKey, value)
			}
			root, err := w.store.RootHash()
			require.NoError(t, err)
			journal := w.store.JournalLen()
			err = w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
			if name == "current" {
				require.NoError(t, err)
				require.Len(t, w.evidence.asked, 3)
			} else {
				require.ErrorIs(t, err, ErrSetupAdminState)
				require.Empty(t, w.evidence.asked)
			}
			after, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
}

// Only the listed native facts are checked. Even a successful read is not
// proof of canonical finality or of the absence of unlisted role holders.
func TestQualF1LocalAdminFactsReadNativeState(t *testing.T) {
	origin := bytes.Repeat([]byte{7}, 32)
	coord := sp238SCoordinator(t, 0)
	shard := coord.ComputeId(origin)
	remote := bytes.Clone(origin)
	for coord.ComputeId(remote) == shard {
		remote[31]++
	}
	token := []byte(sp238SToken)
	roles := [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}
	globalKey := append([]byte(adminTokenKeyPrefix), token...)
	roleKey := append([]byte(adminRolesKeyPrefix), token...)
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)
	for _, name := range []string{"match", "missing type", "wrong type", "paused", "limited transfer", "global burn",
		"missing membership", "missing role holder", "missing roles", "wrong role", "duplicate role", "missing authority", "missing dependency",
		"extra role", "malformed roles", "oversized roles", "code", "pending code", "missing code method", "stale pointer", "contract binding",
		"foreign supply holder", "excluded binding", "foreign origin shard", "unsupported type", "nil receiver", "short hash", "invalid token"} {
		t.Run(name, func(t *testing.T) {
			ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
				b.tokenType = uint32(core.Fungible)
				b.supplyOrigin, b.supplyOriginShard = origin, shard
				boundOrigin := origin
				if name == "foreign supply holder" {
					boundOrigin = remote
				}
				property := remote
				if name == "contract binding" {
					property = append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
				}
				propertyRole := core.ESDTRoleSetNewURI
				if name == "excluded binding" {
					propertyRole = core.ESDTRoleTransfer
				}
				b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
					core.ESDTRoleLocalBurn: {boundOrigin}, core.ESDTRoleLocalMint: {boundOrigin}, propertyRole: {property}},
					core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint, propertyRole)
				if name == "foreign origin shard" {
					b.supplyOriginShard = (shard + 1) % 3
				}
				if name == "unsupported type" {
					b.tokenType = 255
				}
			})
			n := sp238SShard(t, shard, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
			setup := n.withSetup()
			global := []byte{0, 1}
			switch name {
			case "missing type":
				global = nil
			case "wrong type":
				global[1] = 5
			case "paused":
				global[0] = 1
			case "limited transfer":
				global[0] = 2
			case "global burn":
				global[0] = 4
			}
			sp238Put(t, n.store, globalKey, global)
			if name == "missing membership" {
				sp238Put(t, n.store, shardMemberKey(token), nil)
			}
			if name == "stale pointer" {
				sp238Put(t, n.store, pointerKey, qualRecordFrame(binary.BigEndian.AppendUint64(nil, 2), ceb.hash))
			}
			if name == "missing authority" || name == "missing dependency" {
				ref := ceb.references[0]
				if name == "missing dependency" {
					ref = ceb.references[len(ceb.references)-1]
				}
				key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.Kind, ref.ID, ref.Version)...)
				sp238Put(t, n.store, key, nil)
			}
			if name != "missing role holder" {
				holder, err := n.store.LoadAccount(origin)
				require.NoError(t, err)
				user := holder.(state.UserAccountHandler)
				values := roles
				switch name {
				case "missing roles":
					values = nil
				case "wrong role":
					values = [][]byte{roles[0], []byte(core.ESDTRoleNFTCreate)}
				case "duplicate role":
					values = [][]byte{roles[0], roles[0]}
				case "extra role":
					values = append(append([][]byte(nil), roles...), []byte(core.ESDTRoleSetNewURI))
				}
				item, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDTRoles{Roles: values})
				require.NoError(t, err)
				if name == "malformed roles" {
					item = []byte{0xff}
				}
				if name == "oversized roles" {
					item = bytes.Repeat([]byte{1}, setup.codec.maxBytes+1)
				}
				require.NoError(t, user.SaveKeyValue(roleKey, item))
				if name == "code" {
					user.SetCode([]byte("code"))
				}
				require.NoError(t, n.store.SaveAccount(holder))
			}
			if name == "missing code method" || name == "pending code" {
				setup.args.Accounts = &qualConsentFinalAccounts{n.store, func(a vmcommon.AccountHandler) (vmcommon.AccountHandler, error) {
					if name == "pending code" {
						a.(state.UserAccountHandler).SetCode([]byte("pending fixture code"))
						return a, nil
					}
					return &qualConsentMissingCode{a.(qualConsentAccount)}, nil
				}}
			}
			root, err := n.store.RootHash()
			require.NoError(t, err)
			journal := n.store.JournalLen()
			switch name {
			case "nil receiver":
				err = (*SetupShard)(nil).VerifyLocalSetupAdminFacts(token, 1, ceb.hash)
			case "short hash":
				err = setup.VerifyLocalSetupAdminFacts(token, 1, ceb.hash[:31])
			case "invalid token":
				err = setup.VerifyLocalSetupAdminFacts(nil, 1, ceb.hash)
			default:
				err = setup.VerifyLocalSetupAdminFacts(token, 1, ceb.hash)
			}
			if name == "match" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrSetupAdminState)
			}
			after, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, n.store.JournalLen())
		})
	}
}

// Bound and read failure branches of the shared read component.
func TestQualF1CurrentAdminBodyRefusesBoundAndReadFailure(t *testing.T) {
	w := sp238AdminWorldNew(t, nil)
	c := *w.verifier.codec
	fail := errors.New("read failed")
	calls := 0
	a := &stateMocks.UserAccountStub{RetrieveValueCalled: func([]byte) ([]byte, uint32, error) {
		calls++
		return nil, 0, fail
	}}
	_, err := c.currentAdminBody(a, w.token, w.epoch, w.hash)
	require.ErrorIs(t, err, fail)
	require.Equal(t, 1, calls)
	c.maxBytes = 1
	_, err = c.currentAdminBody(a, w.token, w.epoch, w.hash)
	require.Error(t, err)
	require.Equal(t, 1, calls)
	c.maxBytes = 44
	a.RetrieveValueCalled = func([]byte) ([]byte, uint32, error) {
		calls++
		return qualRecordFrame(binary.BigEndian.AppendUint64(nil, w.epoch), w.hash), 0, nil
	}
	_, err = c.currentAdminBody(a, bytes.Repeat([]byte{1}, 40), w.epoch, w.hash)
	require.Error(t, err)
	require.Equal(t, 2, calls)
}

// A commitment to a different management profile is not an admissible CEB
// merely because the hash matches. The recorded D98 exception is family-specific.
func TestQualF1MetaAdminIndependentlyEnforcesImmutableManagerProperties(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.DynamicNFT,
		core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			for name, alter := range map[string]func(*vm.DRWATokenAdminRecord){
				"match":                     func(r *vm.DRWATokenAdminRecord) {},
				"canAddSpecialRoles false":  func(r *vm.DRWATokenAdminRecord) { r.CanAddSpecialRoles = false },
				"mintable":                  func(r *vm.DRWATokenAdminRecord) { r.Mintable = true },
				"burnable":                  func(r *vm.DRWATokenAdminRecord) { r.Burnable = true },
				"canPause":                  func(r *vm.DRWATokenAdminRecord) { r.CanPause = true },
				"canFreeze":                 func(r *vm.DRWATokenAdminRecord) { r.CanFreeze = true },
				"canWipe":                   func(r *vm.DRWATokenAdminRecord) { r.CanWipe = true },
				"canUpgrade":                func(r *vm.DRWATokenAdminRecord) { r.Upgradable = true },
				"canChangeOwner":            func(r *vm.DRWATokenAdminRecord) { r.CanChangeOwner = true },
				"paused":                    func(r *vm.DRWATokenAdminRecord) { r.IsPaused = true },
				"canCreateMultiShard":       func(r *vm.DRWATokenAdminRecord) { r.CanCreateMultiShard = true },
				"creator transfer opposite": func(r *vm.DRWATokenAdminRecord) { r.CanTransferNFTCreateRole = !r.CanTransferNFTCreateRole },
			} {
				t.Run(name, func(t *testing.T) {
					w := sp238AdminWorldNew(t, func(r *vm.DRWATokenAdminRecord, b *cebBody) {
						b.tokenType = uint32(family)
						r.TokenType = []byte(family.String())
						r.CanTransferNFTCreateRole = family != core.Fungible
						role := core.ESDTRoleNFTCreate
						if family == core.Fungible {
							role = core.ESDTRoleLocalMint
						}
						r.Roles = []vm.DRWATokenRoleHolder{{Address: sp238AdminOrigin, Roles: [][]byte{[]byte(role)}}}
						b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{role: {sp238AdminOrigin}}, role)
						alter(r)
						b.expectedTokenAdminStateHash = sp238AdminHash(b.token, b.epoch, r.Owner, string(r.TokenType),
							tokenAdminFlags(*r), b.tokenAdminRoleBindings, 3)
					})
					root, err := w.store.RootHash()
					require.NoError(t, err)
					journal := w.store.JournalLen()
					err = w.verifier.VerifySetupAdminState(w.token, w.epoch, w.hash)
					if name == "match" {
						require.NoError(t, err)
						require.Len(t, w.evidence.asked, 3)
					} else {
						require.ErrorIs(t, err, ErrSetupAdminState)
						require.Empty(t, w.evidence.asked)
					}
					after, err := w.store.RootHash()
					require.NoError(t, err)
					require.Equal(t, root, after)
					require.Equal(t, journal, w.store.JournalLen())
				})
			}
		})
	}
}
