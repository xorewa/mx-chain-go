package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualR24NativeC01CodecUnavailable(t *testing.T) {
	codec := sp238CEBCodec(t)
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	body := &cebBody{tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close"),
		transferMode: fields.transferMode, capabilityMatrix: fields.capabilityMatrix, eligibilityPolicy: fields.eligibilityPolicy}
	// The canonical codec has ten native frame serialization calls. Every
	// unavailable serializer must return no partially encoded policy fields.
	var calls int
	probe := &f2CovMarshalFault{Marshalizer: codec.marshaller}
	c := *codec
	c.marshaller = probe
	got, err := encodeC01PolicyFields(&c)
	require.NoError(t, err)
	require.Equal(t, fields, got)
	calls = probe.calls
	require.Equal(t, 10, calls)
	for at := 1; at <= calls; at++ {
		probe.calls, probe.failAt, probe.err = 0, at, errors.New("native codec unavailable")
		got, err = encodeC01PolicyFields(&c)
		require.Error(t, err)
		require.Equal(t, c01PolicyFields{}, got)
		require.Equal(t, at, probe.calls)
		probe.calls = 0
		data, err := decodeC01PolicyData(&c, body)
		require.Error(t, err)
		require.Nil(t, data)
	}
	got, err = encodeC01PolicyFields(nil)
	require.ErrorIs(t, err, errCEBBody)
	require.Equal(t, c01PolicyFields{}, got)
	for _, different := range []*cebBody{nil, {tokenType: uint32(core.NonFungibleV2)}, {tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close")}} {
		data, err := decodeC01PolicyData(codec, different)
		require.ErrorIs(t, err, errCEBBody)
		require.Nil(t, data)
	}
}

// Read the ordinary local dependency owner's committed bytes; the fixture
// selects no scope, authority, applied plane or executable capability.
func TestQualR24NativeManifestUnavailable(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", nil)
	ceb.install(t, gate, -1)
	_, err := store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	gate = sp238Gate(t, store)
	current, _, err := gate.verifiedCurrentEpoch(ceb.body.token, ceb.body.epoch)
	require.NoError(t, err)
	body, err := decodeCEB(gate.codec, current.body)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	got, err := readCurrentManifestProfileData(current, body)
	require.NoError(t, err)
	require.Equal(t, body.manifest, got.reference)
	for _, unavailable := range []string{"material", "reference"} {
		t.Run(unavailable, func(t *testing.T) {
			// A read-only projection can lose a dependency; it must not
			// substitute unrelated bytes. Never modify the retained store.
			view := *current
			view.references = append([]currentLocalReference(nil), current.references...)
			view.materials = append([][]byte(nil), current.materials...)
			for i, ref := range view.references {
				if string(ref.kind) != cebManifestKind {
					continue
				}
				if unavailable == "material" {
					view.materials[i+2] = nil
				} else {
					view.references = append(view.references[:i], view.references[i+1:]...)
					view.materials = append(view.materials[:i+2], view.materials[i+3:]...)
				}
				break
			}
			got, err := readCurrentManifestProfileData(&view, body)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.Empty(t, got.material)
		})
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

// The genesis fixture is written by the existing native owner, not by a
// test count assertion. The observation is restricted to that local trie.
func TestQualR24NativeRegistryInventoryRead(t *testing.T) {
	cfg, backing := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	store := &qualNativeStore{AccountsAdapter: db, backing: backing}
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	protected := &protectedState{accounts: store}
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, protected.provisionGenesis()
	}))
	root, err := store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	require.Zero(t, store.JournalLen())
	scope := D16CanonicalRegistryInventory(store, root)
	require.Len(t, scope, 1)
	require.NotNil(t, scope[0].Count.Count)
	require.Zero(t, *scope[0].Count.Count)
	require.Empty(t, D16CanonicalRegistryInventory(nil, root))
	require.Empty(t, D16CanonicalRegistryInventory(store, nil))
	require.Empty(t, D16CanonicalRegistryInventory(store, common.EmptyTrieHash))
	require.Empty(t, D16CanonicalRegistryInventory(store, bytes.Repeat([]byte{1}, 32)))
	for _, at := range []int{1, 2} {
		fault := &rootReadFault{AccountsAdapter: store, at: at, failure: errors.New("native root read unavailable")}
		require.Empty(t, D16CanonicalRegistryInventory(fault, root))
		require.Equal(t, at, fault.calls)
	}
	// A committed ordinary account, but no system account, is not a registry.
	ordinary := qualContainmentStore(t)
	a, err := ordinary.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	require.NoError(t, ordinary.SaveAccount(a))
	ordinaryRoot, err := ordinary.Commit()
	require.NoError(t, err)
	require.Empty(t, D16CanonicalRegistryInventory(ordinary, ordinaryRoot))
	// An existing system account without the count record is also unavailable.
	missing := qualContainmentStore(t)
	a, err = missing.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, missing.SaveAccount(a))
	missingRoot, err := missing.Commit()
	require.NoError(t, err)
	require.Empty(t, D16CanonicalRegistryInventory(missing, missingRoot))
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}

func TestQualR24MetaGenesisNativeDataUnavailable(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, false)
	initial := qualDRWADevelopmentMinimumGenesis(t)
	cfg, backing := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	n.store = &qualNativeStore{AccountsAdapter: db, backing: backing}
	boundary, err := NewRollbackContainment(n.store)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: n.store}).provisionMinimumGenesis(initial)
	}))
	root, err := n.store.Commit()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	args := n.imp.args
	args.Accounts = n.store
	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	genesis := &block.MetaBlock{RootHash: root}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	hash, err := core.CalculateHash(args.Marshaller, args.Hasher, genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(hash)
	chainID := []byte("r24-data-fixture")
	domain, err := common.ComputeDRWANetworkDomain(chainID, hash, args.Hasher)
	require.NoError(t, err)
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	args.Activation = func(uint32, uint64) error { return nil }
	args.MetaLinkEntries = 5
	args.RecipientProofTrieDepth = 5
	input := ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: initial.profileDigest, ReleaseDigest: initial.releaseDigest,
		MaxEverTokens: initial.maxEverTokens, RegistryProofBytes: initial.registryProofBytes,
	}, ChainID: chainID, DomainSource: func() []byte { return domain }}
	args.MetaControlInitial = &input
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NotNil(t, owner.metaControlInitial)
	actualHash, actualRoot, err := owner.metaControlInitial.nativeGenesis(owner.metaControlPrior.codec)
	require.NoError(t, err)
	require.Equal(t, hash, actualHash)
	require.Equal(t, root, actualRoot)
	for _, unavailable := range []string{"minimum", "domain-source"} {
		cfg := input
		if unavailable == "minimum" {
			cfg.Minimum = config.DRWAMinimumGenesis{}
		} else {
			cfg.DomainSource = func() []byte { return nil }
		}
		args.MetaControlInitial = &cfg
		unconfigured, err := NewFinalityImport(args)
		require.NoError(t, err)
		require.Nil(t, unconfigured.metaControlInitial)
	}
	// The native retained header cannot be serialized: no genesis data
	// can be consumed. The original chain and actual root remain unchanged.
	codec := *owner.metaControlPrior.codec
	codec.marshaller = &f2CovMarshalFault{Marshalizer: &marshal.GogoProtoMarshalizer{}, failAt: 1, err: errors.New("native header encoding unavailable")}
	actualHash, actualRoot, err = owner.metaControlInitial.nativeGenesis(&codec)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, actualHash)
	require.Nil(t, actualRoot)
	// An independent, incomplete genesis header has no native root.
	incomplete, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	noRoot := &block.MetaBlock{}
	require.NoError(t, incomplete.SetGenesisHeader(noRoot))
	noRootHash, err := core.CalculateHash(args.Marshaller, args.Hasher, noRoot)
	require.NoError(t, err)
	incomplete.SetGenesisHeaderHash(noRootHash)
	unavailable := *owner.metaControlInitial
	unavailable.chain = incomplete
	actualHash, actualRoot, err = unavailable.nativeGenesis(owner.metaControlPrior.codec)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, actualHash)
	require.Nil(t, actualRoot)
	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, n.store.JournalLen())
}

// Real predecessor publication to the native trie, followed by a read-only
// out-of-window observation. This is not an admission or a finality receipt.
func TestQualR24NativeMetaLinkWindowBoundaryRead(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	window := &metaLinkWindow{state: &protectedState{accounts: store}, entries: 5, hashBytes: 32}
	hash := bytes.Repeat([]byte{3}, 32)
	require.NoError(t, window.recordPredecessor(&block.MetaBlock{Nonce: 10, PrevHash: hash}))
	root, err := store.Commit()
	require.NoError(t, err)
	store = qualSP224Reopen(t, store)
	account, err := store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	view := &committedMetaLinkWindow{window: window, account: account.(state.UserAccountHandler)}
	got, err := view.contains(10, 9, hash)
	require.NoError(t, err)
	require.True(t, got)
	got, err = view.contains(15, 9, hash)
	require.NoError(t, err)
	require.False(t, got)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}
