package drwa

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeC7CurrentRoster is a detached observation of one member of a complete
// native installed authority set under the current CEB. It is not a custody,
// availability, cold-policy, signature or authentic appointment result.
type NativeC7CurrentRoster struct {
	AuthorityCount, MemberCount int
	MemberIndex                 uint32
	SetHash                     []byte
}

// ReadNativeC7CurrentRoster joins the C7 current pointer to the complete
// protected authority-set installation, then recomputes the selected member's
// key order from the decoded native body. A documentary index is never an
// input. Custody and current live status have distinct owners and must be
// checked by the caller before any mandatory-cold approval can be credited.
func (i *NativeSetupInception) ReadNativeC7CurrentRoster(boundary *RollbackContainment,
	accounts state.AccountsAdapter, token, cebHash, role, setID []byte, version uint64, memberKey []byte) (*NativeC7CurrentRoster, error) {
	if i != nil && i.privateSelection != nil && (!bytes.Equal(token, i.privateSelection.TokenID) ||
		!bytes.Equal(cebHash, i.privateSelection.CEBHash) ||
		string(setID) != i.privateSelection.RosterSetID || version != i.privateSelection.RosterVersion) {
		return nil, ErrNativeC7Binding
	}
	if i == nil || i.setup == nil || i.setup.args.Registration == nil || i.setup.args.Origin == nil ||
		i.setup.args.Origin.codec == nil || i.setup.args.Origin.codec.state == nil ||
		i.setup.args.Origin.codec.state.accounts != accounts || boundary == nil ||
		check.IfNil(accounts) || len(role) == 0 || len(setID) == 0 ||
		len(memberKey) != ed25519.PublicKeySize {
		return nil, ErrNativeC7Binding
	}
	r := i.setup.args.Registration
	c := i.setup.args.Origin.codec
	var result *NativeC7CurrentRoster
	err := verifyReadOnlyNativeState(boundary.stores, func() error {
		heads, e := i.ReadNativeC7CurrentHeads(boundary, accounts, token, cebHash)
		if e != nil {
			return e
		}
		body, e := decodeCEB(c, heads.CEBBody)
		if e != nil || len(body.authorities) == 0 {
			return ErrNativeC7Binding
		}
		raw, hashes, bundle, e := InstalledProgrammeAuthoritySets(accounts, r.args.Marshaller, r.args.Hasher,
			r.args.RecordBytes, r.args.FieldBytes, r.args.RoleBytes, r.args.MaxMembers, token)
		if e != nil || len(raw) != len(body.authorities) || len(raw) != len(hashes) ||
			!bytes.Equal(bundle, body.authorityBundleHash) {
			return keepNodeLocalFault(e, ErrNativeC7Binding)
		}
		codec, e := newAuthorityBodyCodec(c, authorityBodyBounds{r.args.RecordBytes, r.args.FieldBytes,
			r.args.RoleBytes, r.args.MaxMembers})
		if e != nil {
			return ErrNativeC7Binding
		}
		matched := make([]bool, len(body.authorities))
		for j, value := range raw {
			set, decodeErr := codec.decode(value)
			if decodeErr != nil || !bytes.Equal(set.hash, hashes[j]) || !bytes.Equal(set.programme, body.programID) {
				return ErrNativeC7Binding
			}
			found := -1
			for k, ref := range body.authorities {
				if bytes.Equal(ref.purpose, set.role) && bytes.Equal(ref.setID, set.id) &&
					ref.version == binary.BigEndian.Uint64(set.version) && bytes.Equal(ref.hash, set.hash) {
					if found >= 0 || matched[k] {
						return ErrNativeC7Binding
					}
					found = k
				}
			}
			if found < 0 {
				return ErrNativeC7Binding
			}
			matched[found] = true
			if bytes.Equal(set.role, role) && bytes.Equal(set.id, setID) &&
				binary.BigEndian.Uint64(set.version) == version {
				if result != nil {
					return ErrNativeC7Binding
				}
				for index, key := range set.members {
					if bytes.Equal(key, memberKey) {
						result = &NativeC7CurrentRoster{AuthorityCount: len(raw), MemberCount: len(set.members),
							MemberIndex: uint32(index), SetHash: bytes.Clone(set.hash)}
					}
				}
			}
		}
		for _, ok := range matched {
			if !ok {
				return ErrNativeC7Binding
			}
		}
		if result == nil {
			return ErrNativeC7Binding
		}
		return nil
	}, ErrNativeC7Binding)
	if err != nil {
		return nil, errors.Join(ErrNativeC7Binding, err)
	}
	return result, nil
}
