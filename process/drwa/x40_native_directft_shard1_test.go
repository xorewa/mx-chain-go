package drwa

// SYNTHETIC — the admitted Q01 signer is on shard 0, so the paid direct-FT
// recipient must retain its actual holder facts on destination shard 1.

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestC2JO251RecipientShardOneHolderFacts(t *testing.T) {
	source := newClaudeHolderWorld(t, 0, true)
	facts := newClaudeR31P3FullFactsConfiguredOnShardAndCEB(t, nil, "OPEN", nil, nil, true, 1,
		source)
	require.EqualValues(t, 1, facts.c.n.self)
	require.Equal(t, sp241SHolder(t, 1), facts.origin)
	require.Equal(t, source.w.ceb.hash, facts.c.w.ceb.hash)
	require.Equal(t, facts.c.domain, facts.c.n.imp.args.HolderPriorDomain())
}
