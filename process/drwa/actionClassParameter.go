package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
)

// actionClassesKey holds the closed list of governed action classes the
// metachain genesis committed (Part A L1499-1500: "every v1 governed action
// class in the active operation registry"). Genesis is its only writer. The
// list's content is configuration: this code names no class.
const actionClassesKey = core.ProtectedKeyPrefix + "DRWA@param@actionClasses"

// ErrActionClasses is returned for a class list that cannot be committed, and
// at use for a store whose committed list is absent or not canonical.
var ErrActionClasses = errors.New("DRWA action class list refused")

// encodeActionClasses returns the one encoding of a class list: one frame per
// class {name, subject kind, token-affecting flag}, in ascending order of
// name, without repeats, every class valid for its subject kind.
func encodeActionClasses(codec *registrationRecords, classes []config.DRWAActionClass) ([]byte, error) {
	if codec == nil || len(classes) == 0 {
		return nil, ErrActionClasses
	}
	frames := make([][]byte, len(classes))
	// The classes an activation initializes are the token-subject ones, each
	// under a subject that repeats the token identifier; the activation's
	// write refuses them by size (activationClassesFit). A list that write
	// would refuse for the longest admissible token identifier is refused
	// here, at its admission, so that no admitted list can fail inside an
	// activation's write - by the size rule or by a counter key that does
	// not fit one record.
	var initialized []activationActionClass
	for i, c := range classes {
		subject := governedClassSubject{kind: governedSubjectKind(c.SubjectKind), tokenAffecting: c.TokenAffecting}
		if len(c.Name) == 0 || !validGovernedClassSubject(subject) || i > 0 && classes[i-1].Name >= c.Name {
			return nil, ErrActionClasses
		}
		if subject.kind == governedSubjectToken {
			longest, err := codec.frame([]byte{c.SubjectKind}, make([]byte, longestTokenIdentifier))
			if err != nil {
				return nil, ErrActionClasses
			}
			// The activation initializes the class's counter under the key
			// frame{network domain, subject, class name} (DEFECTS item 47).
			// The domain is the output of the node's hasher
			// (common.ComputeDRWANetworkDomain): one length. A class whose
			// key would not fit one record for the longest admissible token
			// identifier is refused here, as the size rule below is.
			if _, err = codec.frame(make([]byte, codec.hasher.Size()), longest, []byte(c.Name)); err != nil {
				return nil, ErrActionClasses
			}
			initialized = append(initialized, activationActionClass{longest, []byte(c.Name)})
		}
		flag := byte(0)
		if c.TokenAffecting {
			flag = 1
		}
		frame, err := codec.frame([]byte(c.Name), []byte{c.SubjectKind}, []byte{flag})
		if err != nil {
			return nil, ErrActionClasses
		}
		frames[i] = frame
	}
	if len(initialized) != 0 && !activationClassesFit(codec, initialized) {
		return nil, ErrActionClasses
	}
	raw, err := codec.frame(frames...)
	if err != nil {
		return nil, ErrActionClasses
	}
	return raw, nil
}

// longestTokenIdentifier is the length of the longest token identifier the
// native rule admits (vmcommon.ValidateToken: a ticker of at most ten
// characters, a hyphen and six characters). A test compares it with that
// rule.
const longestTokenIdentifier = 17

func decodeActionClasses(codec *registrationRecords, raw []byte) ([]config.DRWAActionClass, error) {
	if codec == nil || len(raw) == 0 {
		return nil, ErrActionClasses
	}
	entries, err := registrationBoundedFields(codec, raw, 1, codec.maxBytes/2, codec.maxBytes)
	if err != nil {
		return nil, ErrActionClasses
	}
	classes := make([]config.DRWAActionClass, len(entries))
	for i, entry := range entries {
		f, e := codec.unframe(entry, 3)
		if e != nil || len(f[1]) != 1 || len(f[2]) != 1 || f[2][0] > 1 {
			return nil, ErrActionClasses
		}
		classes[i] = config.DRWAActionClass{Name: string(f[0]), SubjectKind: f[1][0], TokenAffecting: f[2][0] == 1}
	}
	// One encoding: order, repeats and validity are those of the encoder.
	canonical, err := encodeActionClasses(codec, classes)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrActionClasses
	}
	return classes, nil
}

// CommittedActionClasses reads the class list genesis committed. It is the
// one source of the list for every consumer. A store without the parameter
// and one whose value is not the canonical encoding of a valid list are
// errors.
func CommittedActionClasses(accounts state.AccountsAdapter, marshaller marshal.Marshalizer, hasher hashing.Hasher,
	recordBytes int) ([]config.DRWAActionClass, error) {
	if check.IfNil(accounts) {
		return nil, ErrActionClasses
	}
	codec, err := newRegistrationRecords(accounts, marshaller, hasher, recordBytes)
	if err != nil {
		return nil, errors.Join(ErrActionClasses, err)
	}
	account, err := accounts.GetExistingAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return nil, errors.Join(ErrActionClasses, err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) {
		return nil, ErrActionClasses
	}
	raw, _, err := user.RetrieveValue([]byte(actionClassesKey))
	if err != nil {
		return nil, errors.Join(ErrActionClasses, err)
	}
	return decodeActionClasses(codec, raw)
}

// actionClassSubjects is the list as the governed-action records take it.
func actionClassSubjects(classes []config.DRWAActionClass) map[string]governedClassSubject {
	out := make(map[string]governedClassSubject, len(classes))
	for _, c := range classes {
		out[c.Name] = governedClassSubject{kind: governedSubjectKind(c.SubjectKind), tokenAffecting: c.TokenAffecting}
	}
	return out
}
