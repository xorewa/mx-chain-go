package drwa

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeC7CurrentPhase is a detached observation from the installed CEB,
// immutable registration association, complete installed set and one native
// evaluated header. It is not a custody or supplier appointment result.
type NativeC7CurrentPhase struct {
	Token, IntentID, CEBHash, Role, MemberKey, HeaderHash []byte
	MemberIndex                                           uint32
	HeaderTime                                            uint64
}

// ReadNativeC7CurrentPhase joins the existing native owners at one read-only
// boundary. The caller supplies the proposed identity and appointed member;
// none of those operands is trusted as a current result. A missing header,
// association, CEB, complete roster or member fails closed.
func (i *NativeSetupInception) ReadNativeC7CurrentPhase(boundary *RollbackContainment,
	accounts state.AccountsAdapter, header HeaderTimeSource, token, intentID, cebHash, role, setID []byte,
	version uint64, memberKey []byte) (*NativeC7CurrentPhase, error) {
	if i == nil || i.setup == nil || i.setup.args.Registration == nil || boundary == nil ||
		check.IfNil(accounts) || check.IfNil(header) || header.GetAccountsAdapter() != accounts ||
		len(intentID) == 0 || len(cebHash) == 0 || len(role) == 0 || len(setID) == 0 ||
		len(memberKey) != ed25519.PublicKeySize {
		return nil, ErrNativeC7Binding
	}
	var observed *NativeC7CurrentPhase
	err := verifyReadOnlyNativeState(boundary.stores, func() error {
		ctx, e := header.EvaluatedHeaderTimeContext()
		if e != nil || ctx == nil {
			return ErrNativeC7Binding
		}
		at, _, release, e := ctx.Lease()
		if e != nil {
			return ErrNativeC7Binding
		}
		defer release()
		headerHash, shard := ctx.HeaderIdentity()
		if shard != core.MetachainShardId || len(headerHash) == 0 {
			return ErrNativeC7Binding
		}
		registration := i.setup.args.Registration
		records, e := newRegistrationRecords(accounts, registration.args.Marshaller,
			registration.args.Hasher, registration.args.RecordBytes)
		if e != nil {
			return ErrNativeC7Binding
		}
		intent, _, e := records.registeredToken(token)
		if e != nil || intent == nil {
			return keepNodeLocalFault(e, ErrNativeC7Binding)
		}
		_, _, nativeIntentID, e := records.identity(intent.body)
		if e != nil || !bytes.Equal(nativeIntentID, intentID) {
			return ErrNativeC7Binding
		}
		heads, e := i.ReadNativeC7CurrentHeads(boundary, accounts, token, cebHash)
		if e != nil || heads == nil || !bytes.Equal(heads.Token, token) ||
			!bytes.Equal(heads.CEBHash, cebHash) {
			return keepNodeLocalFault(e, ErrNativeC7Binding)
		}
		body, e := decodeCEB(i.setup.args.Origin.codec, heads.CEBBody)
		if e != nil || !bytes.Equal(body.programID, intent.body.programID) {
			return ErrNativeC7Binding
		}
		roster, e := i.ReadNativeC7CurrentRoster(boundary, accounts, token, cebHash,
			role, setID, version, memberKey)
		if e != nil || roster == nil || roster.AuthorityCount == 0 || roster.MemberCount == 0 {
			return keepNodeLocalFault(e, ErrNativeC7Binding)
		}
		observed = &NativeC7CurrentPhase{Token: bytes.Clone(token), IntentID: bytes.Clone(nativeIntentID),
			CEBHash: bytes.Clone(heads.CEBHash), Role: bytes.Clone(role), MemberKey: bytes.Clone(memberKey),
			MemberIndex: roster.MemberIndex, HeaderHash: bytes.Clone(headerHash), HeaderTime: uint64(at)}
		return nil
	}, ErrNativeC7Binding)
	if err != nil {
		return nil, errors.Join(ErrNativeC7Binding, err)
	}
	return observed, nil
}
