package drwa

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S3/P21 v1: a local public-construction projection only, conditioned on
// an already admitted DynamicNFT mutation class, native role and exact
// predecessor. Architecture L3183-3188 and qualification L329 require the
// complete resulting schema and mutable field set, and prohibit inferring
// distributed support from this local result. This finite alphabet is a
// synthetic schema fixture, not a selected programme policy or runtime bound.
type sp217MetadataState uint8

const (
	sp217OriginalAttributes sp217MetadataState = iota
	sp217FirstAttributes
	sp217SecondAttributes
)

func (s sp217MetadataState) attributes() string {
	return [...]string{"attrs", "model attributes A", "model attributes B"}[s]
}

// The schema permits either replacement, or explicitly refuses a candidate.
// The old public construction is unchanged on refusal.
func sp217MetadataNext(s, replacement sp217MetadataState, schemaAccepts bool) (sp217MetadataState, bool) {
	if !schemaAccepts {
		return s, false
	}
	return replacement, true
}

type sp217MetadataSchema struct {
	accept bool
}

func (p sp217MetadataSchema) VerifyMetadataMutation(metadataMutationEvidence, *HeaderTimeContext) (metadataFields, error) {
	if !p.accept {
		return 0, errors.New("synthetic resulting schema refusal")
	}
	return metadataAttributes, nil
}

func TestQualSP217MetadataLocalConstructionModelV1(t *testing.T) {
	// From the initial state, every distinct replacement state is reachable
	// in one step. Every state has the same two replacement actions, each
	// with an accepted and refused schema verdict: 3 x 2 x 2 = 12 edges.
	for _, state := range []sp217MetadataState{sp217OriginalAttributes, sp217FirstAttributes, sp217SecondAttributes} {
		for _, replacement := range []sp217MetadataState{sp217FirstAttributes, sp217SecondAttributes} {
			for _, schemaAccepts := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%d/accepted=%t", state, replacement, schemaAccepts), func(t *testing.T) {
					f, addresses := f2MetadataDistribution(t, core.DynamicNFT)
					x, caller := f[2], addresses[2]
					f2MetadataRole(t, x.store, caller, core.ESDTRoleNFTUpdateAttributes)
					_, err := x.store.Commit()
					require.NoError(t, err)

					// Compare the complete public metadata, family, nonce and
					// quantity, not just the field the action intends to change.
					checkState := func(want sp217MetadataState) {
						holder, e := x.store.GetExistingAccount(caller)
						require.NoError(t, e)
						record, absent, e := x.storage.GetESDTNFTTokenOnDestination(holder.(vmcommon.UserAccountHandler), f2MetadataKey, 1)
						require.NoError(t, e)
						require.False(t, absent)
						require.Equal(t, uint32(core.DynamicNFT), record.Type)
						require.Equal(t, big.NewInt(1), record.Value)
						expected := &esdt.MetaData{Nonce: 1, Name: []byte("initial"),
							Creator:   []byte{8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8},
							Royalties: 10, Hash: []byte("hash"), Attributes: []byte(want.attributes()), URIs: [][]byte{[]byte("uri")}}
						require.Equal(t, expected, record.TokenMetaData)
					}

					apply := func(to sp217MetadataState, accept bool) error {
						boundary, e := NewRollbackContainment(x.store)
						require.NoError(t, e)
						c := f2MetadataCase{function: core.BuiltInFunctionESDTNFTUpdateAttributes,
							role: core.ESDTRoleNFTUpdateAttributes, args: [][]byte{[]byte(to.attributes())}}
						view := lifecycleReadView{token: f2MetadataToken, tokenType: uint32(core.DynamicNFT),
							cebEpoch: 1, activation: "Active", lifecycle: "OPEN"}
						input := f2MetadataInput(c, caller)
						args := f2MetadataArgs(x.store, x.coordinator)
						e = boundary.Execute(func() (*vmcommon.VMOutput, error) {
							return runMetadataMutation(boundary.stores, view, nil, args, x.hook, input, sp217MetadataSchema{accept})
						})
						if e != nil {
							return e
						}
						roots, output, e := boundary.Commit()
						require.NoError(t, e)
						require.Len(t, output, 1)
						require.Equal(t, vmcommon.Ok, output[0].ReturnCode)
						require.NoError(t, x.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
						return nil
					}

					checkState(sp217OriginalAttributes)
					if state != sp217OriginalAttributes {
						require.NoError(t, apply(state, true))
					}
					checkState(state)
					root, err := x.store.RootHash()
					require.NoError(t, err)
					journal := x.store.JournalLen()
					next, accepted := sp217MetadataNext(state, replacement, schemaAccepts)
					err = apply(replacement, schemaAccepts)
					if accepted {
						require.NoError(t, err)
					} else {
						require.Error(t, err)
						after, e := x.store.RootHash()
						require.NoError(t, e)
						require.Equal(t, root, after)
						require.Equal(t, journal, x.store.JournalLen())
					}
					checkState(next)

					// Bounded progress to the synthetic requested construction B:
					// terminal when already at B, otherwise one accepted action.
					// The schema-refusal edge does not assert eventual approval.
					if next != sp217SecondAttributes {
						progress, ok := sp217MetadataNext(next, sp217SecondAttributes, true)
						require.True(t, ok)
						require.Equal(t, sp217SecondAttributes, progress)
						require.NoError(t, apply(sp217SecondAttributes, true))
						checkState(progress)
					}
				})
			}
		}
	}
}
