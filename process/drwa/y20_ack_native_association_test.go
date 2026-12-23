package drwa

import "testing"

func TestY20AckNativeAssociationBeforeProjection(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	got, err := j.e.r.w.candidate.classifyOwn(j.e.token)
	if err != nil || got {
		t.Fatalf("projection should be pending before the ACK: member=%v err=%v", got, err)
	}
	r := j.e.r.w.candidate
	registered, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
	if err != nil || !registered {
		t.Fatalf("atomic registration association must admit the pending token: member=%v err=%v", registered, err)
	}
	ordinary, err := r.HasDRWANativeRegistration(r.writer.state.accounts, []byte("ORD-abcdef"))
	if err != nil || ordinary {
		t.Fatalf("ordinary token must not enter the phase ACK driver: member=%v err=%v", ordinary, err)
	}
}

func TestY20AckCorruptNativeAssociationNeverAdmitsDriver(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r := j.e.r.w.candidate
	account, err := r.writer.state.systemAccount()
	if err != nil {
		t.Fatal(err)
	}
	key := append([]byte(registrationAssociationPrefix), j.e.token...)
	if err = account.SaveKeyValue(key, []byte("corrupt native association")); err != nil {
		t.Fatal(err)
	}
	if err = r.writer.state.accounts.SaveAccount(account); err != nil {
		t.Fatal(err)
	}
	registered, err := r.HasDRWANativeRegistration(r.writer.state.accounts, j.e.token)
	if err == nil || registered {
		t.Fatalf("corrupt native association must stop admission: member=%v err=%v", registered, err)
	}
}
