package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// M04 proposal for the six existing synthetic programmes (O253/254).
// Family alternatives and two series per family are test labels, not actual
// registered identifiers, roles, admitted CEBs, or new production wire formats.
// The first P2 FT selection remains unchanged. The real store/readers below
// are exercised with an explicitly labelled test supplier.
type pre10M04Record struct {
	token, body, hash, pointer, activation, lifecycle []byte
	fields                                            lifecycleCEBFields
	refs                                              []currentLocalReference
	materials                                         [][]byte
}

type pre10M04Host struct {
	byToken map[string]*pre10M04Record
	byBody  map[string]*pre10M04Record
}

func (h *pre10M04Host) IsInterfaceNil() bool { return h == nil }
func (h *pre10M04Host) VerifyCurrent(token, pointer, body []byte) error {
	r := h.byToken[string(token)]
	if r == nil || !bytes.Equal(r.pointer, pointer) || !bytes.Equal(r.body, body) {
		return errCurrentLocalDependency
	}
	return nil
}
func (h *pre10M04Host) Dependencies(body []byte) ([]currentLocalReference, error) {
	r := h.byBody[string(body)]
	if r == nil {
		return nil, errCurrentLocalDependency
	}
	return r.refs, nil
}
func (h *pre10M04Host) VerifyDependency(ref currentLocalReference, material []byte) error {
	r := h.byToken[string(ref.id)]
	if r == nil {
		return errCurrentLocalDependency
	}
	for i, expected := range r.refs {
		if bytes.Equal(ref.kind, expected.kind) && bytes.Equal(ref.version, expected.version) &&
			bytes.Equal(ref.hash, expected.hash) && bytes.Equal(material, r.materials[i]) {
			return nil
		}
	}
	return errCurrentLocalDependency
}
func (h *pre10M04Host) LifecycleFields(body []byte) (lifecycleCEBFields, error) {
	r := h.byBody[string(body)]
	if r == nil {
		return lifecycleCEBFields{}, errCurrentLifecycle
	}
	return r.fields, nil
}
func (h *pre10M04Host) VerifyLifecycle(token []byte, epoch uint64, hash, activation, lifecycle []byte, context *HeaderTimeContext) error {
	r := h.byToken[string(token)]
	if r == nil || epoch != 1 || context == nil || !bytes.Equal(r.hash, hash) ||
		!bytes.Equal(r.activation, activation) || !bytes.Equal(r.lifecycle, lifecycle) {
		return errCurrentLifecycle
	}
	return nil
}

func TestQualPre10SP235M04ProgrammeSeriesNativeReadback(t *testing.T) {
	// Literal independent policy oracle: O244/O255 closure selections, A847–854
	// family vocabulary. P2 FT's existing selection is not replaced by a label.
	programmes := []struct {
		n       int
		closure string
	}{
		{1, "burn-and-retire"}, {2, "preserve-and-close"}, {3, "burn-and-retire"},
		{4, "preserve-and-close"}, {5, "burn-and-retire"}, {6, "preserve-and-close"},
	}
	families := []struct {
		ticker string
		family core.ESDTType
	}{
		{"QFT", core.Fungible}, {"QNFT", core.NonFungibleV2}, {"QSFT", core.SemiFungible},
		{"QMETA", core.MetaFungible}, {"QDNFT", core.DynamicNFT}, {"QDSFT", core.DynamicSFT}, {"QDMETA", core.DynamicMeta},
	}
	hasher := blake2b.NewBlake2b()
	for _, p := range programmes {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", p.n)
		t.Run(programme, func(t *testing.T) {
			design, err := syntheticTerminalDesignFor(programme)
			require.NoError(t, err)
			require.Equal(t, p.closure, design.closure)
			f, _, _ := qualSetupNew(t, uint32(core.Fungible), p.closure == "preserve-and-close", true)
			store := f.x.f.store
			host := &pre10M04Host{byToken: map[string]*pre10M04Record{}, byBody: map[string]*pre10M04Record{}}
			epoch := binary.BigEndian.AppendUint64(nil, 1)
			for _, family := range families {
				t.Run(family.ticker, func(t *testing.T) {
					records := make([]*pre10M04Record, 2)
					for i, phase := range []string{"OPEN", "SETUP"} {
						// Distinct independently governed series, same family/programme.
						// Three item nonces share series A's single record; series B
						// has its own different CEB, authority and lifecycle.
						token := []byte(fmt.Sprintf("%s-%06x", family.ticker, p.n*16+i+1))
						require.True(t, vmcommon.ValidateToken(token))
						require.NotContains(t, host.byToken, string(token))
						body := qualRecordFrame([]byte("SYNTHETIC-M04-TEST-ONLY"), []byte(programme), token,
							[]byte(family.family.String()), []byte(p.closure), []byte(fmt.Sprintf("series-%d-authority", i+1)))
						hash := hasher.Compute(string(body))
						r := &pre10M04Record{token: token, body: body, hash: hash, pointer: qualRecordFrame(epoch, hash),
							activation: qualLifecycleParent(token, hasher.Compute("synthetic M04 intent "+string(token)), "Active"),
							lifecycle:  qualRecordFrame(token, epoch, []byte(phase)),
							fields: lifecycleCEBFields{closurePlan: []byte(p.closure), supplyOrigin: bytes.Clone(f.h.fields.supplyOrigin),
								supplyOriginShard: f.h.fields.supplyOriginShard, tokenType: uint32(family.family)}}
						for _, kind := range []string{"authority", "public-schema", "gas-schedule", "profile-parser", "token-admin"} {
							material := qualRecordFrame([]byte("synthetic M04 dependency"), []byte(kind), []byte(programme), token)
							ref := currentLocalReference{[]byte(kind), token, []byte{1}, hasher.Compute(string(material))}
							r.refs = append(r.refs, ref)
							r.materials = append(r.materials, material)
							qualRecordPut(t, store, append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ref.kind, ref.id, ref.version)...), material)
						}
						qualRecordPut(t, store, append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...), r.pointer)
						qualRecordPut(t, store, append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, epoch)...), body)
						qualRecordPut(t, store, shardMemberKey(token), []byte{1})
						qualRecordPut(t, store, append([]byte(registrationActivationPrefix), token...), r.activation)
						qualRecordPut(t, store, append([]byte(lifecycleRecordPrefix), qualRecordFrame(token)...), r.lifecycle)
						host.byToken[string(token)], host.byBody[string(body)] = r, r
						records[i] = r
					}
					_, err := store.Commit()
					require.NoError(t, err)
					a, b := records[0], records[1]
					require.NotEqual(t, a.token, b.token)
					require.NotEqual(t, a.hash, b.hash)
					require.NotEqual(t, a.refs[0].hash, b.refs[0].hash)
					current, err := newCurrentLocalDependencies(store, f.r.current.codec.marshaller, hasher, 4096, 10, host)
					require.NoError(t, err)
					reader, err := newCurrentLifecycleReader(current, f.r.boundary, f.r.source, f.r.coordinator)
					require.NoError(t, err)
					unchanged := func(call func()) {
						t.Helper()
						root, err := store.RootHash()
						require.NoError(t, err)
						root = bytes.Clone(root)
						journal := store.JournalLen()
						call()
						after, err := store.RootHash()
						require.NoError(t, err)
						require.Equal(t, root, after)
						require.Equal(t, journal, store.JournalLen())
					}
					read := func(token, hash []byte, want *pre10M04Record, phase string, refusal error) {
						t.Helper()
						calls := 0
						outputs := len(f.r.boundary.outputs)
						unchanged(func() {
							err := f.r.boundary.Execute(func() (*vmcommon.VMOutput, error) {
								return reader.withCurrent(f.context, token, 1, hash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
									calls++
									require.NotNil(t, want)
									require.Equal(t, want.token, v.token)
									require.Equal(t, want.hash, v.cebHash)
									require.EqualValues(t, 1, v.cebEpoch)
									require.Equal(t, uint32(family.family), v.tokenType)
									require.Equal(t, p.closure, string(v.closurePlan))
									require.Equal(t, "Active", v.activation)
									require.Equal(t, phase, v.lifecycle)
									require.Equal(t, want.fields.supplyOrigin, v.supplyOrigin)
									require.Equal(t, want.fields.supplyOriginShard, v.supplyOriginShard)
									return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
								})
							})
							if refusal != nil {
								require.ErrorIs(t, err, refusal)
								require.Zero(t, calls)
								require.Len(t, f.r.boundary.outputs, outputs)
							} else {
								require.NoError(t, err)
								require.Equal(t, 1, calls)
							}
						})
					}
					// Same-store positive controls for both distinct identifiers.
					read(a.token, a.hash, a, "OPEN", nil)
					read(b.token, b.hash, b, "SETUP", nil)
					read(a.token, b.hash, nil, "", errCurrentLocalDependency)
					read(b.token, a.hash, nil, "", errCurrentLocalDependency)
					// Every nonce uses the identical policy coordinate; only
					// the numeric supply/position key carries the item nonce.
					if family.family != core.Fungible {
						codec := qualRootLeafCodec(t)
						var previous []byte
						for nonce := uint64(1); nonce <= 3; nonce++ {
							key, err := codec.nonceKey(a.token, family.family, nonce)
							require.NoError(t, err)
							got, err := codec.decodeNonceKey(key, a.token, family.family)
							require.NoError(t, err)
							require.Equal(t, nonce, got)
							require.NotEqual(t, previous, key)
							previous = key
							unchanged(func() {
								view, err := current.resolve(a.token, 1, a.hash)
								require.NoError(t, err)
								require.Equal(t, a.body, view.body)
								require.Equal(t, a.pointer, view.pointer)
								require.Equal(t, a.refs, view.references)
								require.Equal(t, append([]byte(currentLocalPointerPrefix), qualRecordFrame(a.token)...), view.keys[0])
								require.Equal(t, append([]byte(currentLocalBodyPrefix), qualRecordFrame(a.token, epoch)...), view.keys[1])
								require.Equal(t, a.materials, view.materials[2:])
							})
							read(a.token, a.hash, a, "OPEN", nil)
							qualified := append(bytes.Clone(a.token), sp235Nonce(nonce)...)
							read(qualified, a.hash, nil, "", errCurrentLifecycle)
							read(b.token, b.hash, b, "SETUP", nil)
						}
					}
					read(a.token, a.hash, a, "OPEN", nil)
					read(b.token, b.hash, b, "SETUP", nil)
				})
			}
		})
	}
}

// Bind the proposal to the established native CEB codec, replica writer and
// setupCurrentHost as well as the exact test supplier above. Activation and
// lifecycle inputs remain labelled local replica fixtures: they are not a
// claim of authentic finality, a new activation route, or positive admission.
func TestQualPre10SP235M04NativeCEBSeriesReadback(t *testing.T) {
	for shard := uint32(0); shard < 3; shard++ {
		t.Run(fmt.Sprintf("shard-%d", shard), func(t *testing.T) {
			qualPre10SP235M04NativeCEBSeriesReadback(t, shard)
		})
	}
}

func qualPre10SP235M04NativeCEBSeriesReadback(t *testing.T, shard uint32) {
	t.Helper()
	families := []struct {
		ticker string
		family core.ESDTType
	}{
		{"QFT", core.Fungible}, {"QNFT", core.NonFungibleV2},
		{"QSFT", core.SemiFungible}, {"QMETA", core.MetaFungible},
		{"QDNFT", core.DynamicNFT}, {"QDSFT", core.DynamicSFT}, {"QDMETA", core.DynamicMeta},
	}
	for p, plan := range []string{"burn-and-retire", "preserve-and-close", "burn-and-retire", "preserve-and-close", "burn-and-retire", "preserve-and-close"} {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", p+1)
		for _, family := range families {
			t.Run(programme+"/"+family.ticker, func(t *testing.T) {
				cebs := make([]*sp238CEB, 2)
				for i := range cebs {
					token := fmt.Sprintf("%s-%06x", family.ticker, (p+1)*16+i+1)
					cebs[i] = sp238NewCEB(t, token, 1, plan, func(b *cebBody) {
						b.programID = []byte(programme)
						b.tokenType = uint32(family.family)
						// Distinct synthetic reference identities, not actual
						// appointments; retain the existing fixture material.
						for j := range b.authorities {
							b.authorities[j].setID = []byte(token + "/" + string(b.authorities[j].purpose))
						}
					})
				}
				a, b := cebs[0], cebs[1]
				require.NotEqual(t, a.hash, b.hash)
				require.NotEqual(t, a.body.authorities[0].setID, b.body.authorities[0].setID)
				activation := func(c *sp238CEB) []byte {
					return qualLifecycleParent(c.body.token, sp226Hash(append([]byte("synthetic M04 intent "), c.body.token...)), "Active")
				}
				n := sp238SShard(t, shard, a, activation(a))
				sp238SActivationReplica(t, n.store, n.gate, b, activation(b))
				// A and B are independent local replica pre-states, not
				// transitions executed or qualified by this row.
				n.put(sp238SLifecycleKey(string(a.body.token)), sp238SLifecycle(string(a.body.token), 1, "OPEN"))
				_, err := n.store.Commit()
				require.NoError(t, err)

				check := func(c *sp238CEB, phase string) {
					t.Helper()
					root, journal := bytes.Clone(n.root()), n.store.JournalLen()
					hash, dependency, err := n.gate.VerifyCurrentEpoch(c.body.token, 1)
					require.NoError(t, err)
					require.Equal(t, c.hash, hash)
					require.Equal(t, c.commitment(t), dependency)
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
					view, err := n.reader.current.resolve(c.body.token, 1, c.hash)
					require.NoError(t, err)
					require.Equal(t, c.raw, view.body)
					require.Equal(t, c.hash, view.hash)
					require.Equal(t, c.materials, view.materials[2:])
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
					decoded, err := decodeCEB(n.codec, view.body)
					require.NoError(t, err)
					require.Equal(t, []byte(programme), decoded.programID)
					require.Equal(t, c.body.authorities, decoded.authorities)
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
					calls := 0
					require.NoError(t, n.read(c, sp238SOk(&calls, func(v lifecycleReadView) {
						require.Equal(t, c.body.token, v.token)
						require.Equal(t, c.hash, v.cebHash)
						require.EqualValues(t, 1, v.cebEpoch)
						require.Equal(t, uint32(family.family), v.tokenType)
						require.Equal(t, plan, string(v.closurePlan))
						require.Equal(t, phase, v.lifecycle)
						require.Equal(t, "Active", v.activation)
					})))
					require.Equal(t, 1, calls)
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
				}
				refuse := func(token, hash []byte, want error) {
					t.Helper()
					root, journal := bytes.Clone(n.root()), n.store.JournalLen()
					outputs, calls := len(n.boundary.outputs), 0
					err := n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
						return n.reader.withCurrent(n.context, token, 1, hash, sp238SOk(&calls, nil))
					})
					require.ErrorIs(t, err, want)
					require.Zero(t, calls)
					require.Len(t, n.boundary.outputs, outputs)
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
				}
				check(a, "OPEN")
				check(b, "SETUP")
				refuse(a.body.token, b.hash, errCurrentLocalDependency)
				refuse(b.body.token, a.hash, errCurrentLocalDependency)
				if family.family != core.Fungible {
					for nonce := uint64(1); nonce <= 3; nonce++ {
						key, err := qualRootLeafCodec(t).nonceKey(a.body.token, family.family, nonce)
						require.NoError(t, err)
						got, err := qualRootLeafCodec(t).decodeNonceKey(key, a.body.token, family.family)
						require.NoError(t, err)
						require.Equal(t, nonce, got)
						refuse(append(bytes.Clone(a.body.token), sp235Nonce(nonce)...), a.hash, errCurrentLifecycle)
						check(a, "OPEN")
						check(b, "SETUP")
					}
				}
				check(a, "OPEN")
				check(b, "SETUP")
			})
		}
	}
}
