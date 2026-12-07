package drwa

import vmcommon "github.com/multiversx/mx-chain-vm-common-go"

// governedActionOccupancy is a detached observation of the one canonical
// token aggregate, not another persisted counter or a completion proof.
// Retirement/singleton/emptiness consumers inspect total, not just ordinary.
type governedActionOccupancy struct {
	total, ordinary, protected uint64
	members                    []governedActionMember
	key, raw                   []byte
}

// liveTokenActions supplies the existing aggregate to class consumers within
// their owning evaluated state boundary. Missing/unreadable state is not
// an empty aggregate. Root/network classes are not token subjects.
func (g *governedActionRecords) liveTokenActions(token []byte) (governedActionOccupancy, error) {
	if !vmcommon.ValidateToken(token) {
		return governedActionOccupancy{}, errGovernedActionRecord
	}
	key, err := g.key("active", g.domain, token)
	if err != nil {
		return governedActionOccupancy{}, err
	}
	raw, err := g.read(key)
	if err != nil {
		return governedActionOccupancy{}, err
	}
	members, err := g.members(raw)
	if err != nil {
		return governedActionOccupancy{}, err
	}
	count := governedActionOccupancy{key: key, raw: raw, members: members, total: uint64(len(members))}
	for _, member := range members {
		if member.protected {
			count.protected++
		} else {
			count.ordinary++
		}
	}
	return count, nil
}
