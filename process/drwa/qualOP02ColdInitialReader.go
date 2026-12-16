//go:build drwa_op02_qualification

package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/state"
)

// NewOP02ColdInitialReader joins the existing importer to a copied, read-only
// shard execution parent for an offline qualification. The ordinary factory
// requires the registered holder classes before it installs this prior reader.
// OP02 has no holder action, so the qualification command installs only that
// existing reader. The full INITIAL predicate and native state protection are
// unchanged; no caller supplies a predecessor root or profile digest.
func NewOP02ColdInitialReader(args ArgsFinalityImport) (*FinalityImport,
	op02ColdProfileReader, error) {
	if args.SelfShardID == core.MetachainShardId || check.IfNil(args.HolderPriorChain) ||
		check.IfNil(args.HolderPriorFlags) || args.HolderPriorDomain == nil ||
		args.MetaControlInitial == nil || args.InitialPlaneDeploymentIdentity == nil ||
		args.Activation == nil || args.RecipientEvidenceBytes <= 0 {
		return nil, nil, ErrFinalityImport
	}
	accounts, ok := args.Accounts.(*state.AccountsDB)
	if !ok || accounts == nil || accounts.VerifyDRWANetworkPlaneHeadProtection() != nil {
		return nil, nil, ErrFinalityImport
	}
	owner, err := NewFinalityImport(args)
	if err != nil {
		return nil, nil, err
	}
	owner.holderPrior = newNativeExecutionPriorReader(args, args.HolderPriorChain, args.HolderPriorFlags)
	if owner.holderPrior == nil {
		return nil, nil, ErrFinalityImport
	}
	read := owner.NativeInitialActiveProfileReader(args.Source)
	if read == nil {
		return nil, nil, ErrFinalityImport
	}
	return owner, read, nil
}

// BeginOP02ColdRead captures S's actual execution parent without executing S
// or importing any transaction. It is intentionally narrower than BeginBlock:
// OP02 is a pre-execution read-only qualification. The same private native
// prior reader validates the hash, nonce, root and unchanged AccountsDB root.
func (f *FinalityImport) BeginOP02ColdRead(header data.HeaderHandler, hash []byte) error {
	return f.beginOP02ColdRead(header, hash)
}
