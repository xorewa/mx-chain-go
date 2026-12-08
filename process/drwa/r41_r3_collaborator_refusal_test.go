package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// Test-only fault in a parser collaborator; the signed original is not
// changed. The real processor must refuse inconsistent observations.
type r41R3Parser struct {
	process.ArgumentsParser
	inconsistent      bool
	unavailable       bool
	unavailableChecks int
}

func (p *r41R3Parser) IsInterfaceNil() bool {
	if p.unavailable {
		p.unavailableChecks++
		return true
	}
	return p == nil
}

func (p *r41R3Parser) ParseCallData(data string) (string, [][]byte, error) {
	name, args, err := p.ArgumentsParser.ParseCallData(data)
	if err == nil && p.inconsistent && name == core.BuiltInFunctionESDTTransfer && len(args) == 2 {
		args = cloneFields(args)
		args[1] = append([]byte(nil), 0x01)
	}
	return name, args, err
}

// The fixture asserts the real native paid refusal, no change to either
// token balance and no protected write. No policy or authority is admitted.
func TestR41R3NativeOriginalParserDisagreement(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			selected, err := owner.selectedOriginal(tx)
			require.NoError(t, err)
			p := &r41R3Parser{ArgumentsParser: owner.args.Source.ArgsParser, inconsistent: true}
			owner.args.Source.ArgsParser = p
			observed, err := owner.selectedOriginal(tx)
			require.NoError(t, err)
			require.Equal(t, selected.token, observed.token)
			require.NotEqual(t, selected.arguments[1], observed.arguments[1])
		})
}

type r41R3Current struct {
	*claudeAcceptCurrent
	parser *r41R3Parser
}

func (c *r41R3Current) CurrentDirectPositionBinding(header *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	binding, err := c.claudeAcceptCurrent.CurrentDirectPositionBinding(header, token)
	// The original trusted parser becomes unavailable after the earlier
	// owner checks. No successful effect, CEB or authority is installed.
	c.parser.unavailable = true
	return binding, err
}

func TestR41R3NativeRouteRefusesLateProviderUnavailable(t *testing.T) {
	var current *r41R3Current
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
			real, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
			require.NoError(t, err)
			selected, err := owner.selectedOriginal(tx)
			require.NoError(t, err)
			version := core.NotSpecified
			// Same test-only detached binding as the existing acceptance
			// fixture. It is not an admitted programme or resource quote.
			binding := positionTransferBinding{token: bytes.Clone(selected.token), epoch: 1,
				cebHash: owner.args.Setup.codec.hasher.Compute("detached test binding"),
				maxLegs: 1, maxKeys: 2, leafVersion: &version}
			p := &r41R3Parser{ArgumentsParser: owner.args.Source.ArgsParser}
			owner.args.Source.ArgsParser = p
			current = &r41R3Current{claudeAcceptCurrent: &claudeAcceptCurrent{
				nativeDirectPositionContext: real, binding: binding,
			}, parser: p}
			owner.args.Current = current
			owner.args.PositiveAmountBytes = 32
			owner.args.DirectHolderGas = 7
		})
	require.NotNil(t, current)
	require.Equal(t, 1, current.calls)
	require.True(t, current.parser.unavailable)
	require.Positive(t, current.parser.unavailableChecks)
}
