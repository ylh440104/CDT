package main

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type deadlineFixture struct {
	calls                    []time.Time
	rejectFirst, rejectClear bool
}

func (f *deadlineFixture) SetDeadline(v time.Time) error {
	f.calls = append(f.calls, v)
	if len(f.calls) == 1 && f.rejectFirst || v.IsZero() && f.rejectClear {
		return errors.New("fixture rejected deadline")
	}
	return nil
}

func TestOwnedSOCKSAdmissionClearsOnceBeforeHandoff(t *testing.T) {
	now := time.Unix(123, 456)
	budget := newOwnedSOCKSAdmission(2, ownedSOCKSSetupLimit)
	c1, c2, c3 := new(deadlineFixture), new(deadlineFixture), new(deadlineFixture)
	a, err := budget.acquire(c1, now)
	if err != nil || !c1.calls[0].Equal(now.Add(10*time.Second)) {
		t.Fatal("absolute setup deadline", err)
	}
	b, err := budget.acquire(c2, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if use, err := budget.acquire(c3, now); use != nil || !errors.Is(err, errSOCKSSetupCapacity) || len(c3.calls) != 0 {
		t.Fatal("pending capacity was not enforced")
	}
	if err := a.ready(); err != nil || len(c1.calls) != 2 || !c1.calls[1].IsZero() {
		t.Fatal("handoff did not clear", err)
	}
	a.release()
	if len(budget.pending) != 1 {
		t.Fatal("duplicate release changed ownership")
	}
	x, err := budget.acquire(c3, now)
	if err != nil {
		t.Fatal("admitted setup did not free a slot", err)
	}
	x.release()
	b.release()
	if len(budget.pending) != 0 || len(c2.calls) != 1 {
		t.Fatal("cancelled setup leaked slot or rearmed its deadline")
	}
}

func TestOwnedSOCKSAdmissionReleasesDeadlineFailures(t *testing.T) {
	guard := newOwnedSOCKSAdmission(1, time.Minute)
	if lease, err := guard.acquire(&deadlineFixture{rejectFirst: true}, time.Now()); lease != nil || err == nil || len(guard.pending) != 0 {
		t.Fatal("acquisition error leaked slot or admitted a lease")
	}
	x, err := guard.acquire(&deadlineFixture{rejectClear: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := x.ready(); err == nil || len(guard.pending) != 0 {
		t.Fatal("clear failure must close before app or free slot")
	}
	x.release()
	if len(guard.pending) != 0 {
		t.Fatal("double release")
	}
}

func TestOwnedSOCKSAdmissionParallelAccounting(t *testing.T) {
	g := newOwnedSOCKSAdmission(ownedSOCKSSetupMax, ownedSOCKSSetupLimit)
	var all sync.WaitGroup
	for i := 0; i < 12; i++ {
		all.Add(1)
		go func() {
			defer all.Done()
			for j := 0; j < 40; j++ {
				conn := new(deadlineFixture)
				lease, err := g.acquire(conn, time.Now())
				if err != nil {
					t.Error(err)
					return
				}
				if err := lease.ready(); err != nil {
					t.Error(err)
				}
				lease.release()
			}
		}()
	}
	all.Wait()
	if len(g.pending) != 0 {
		t.Fatal("parallel simulated admissions leaked capacity")
	}
}

func TestOwnedSOCKSCredentialConfiguration(t *testing.T) {
	for _, f := range []struct {
		user, pass string
		ok         bool
	}{
		{"", "", true}, {"u", "p", true}, {"u", "", false}, {"", "p", false},
		{strings.Repeat("u", 255), strings.Repeat("p", 255), true},
		{strings.Repeat("u", 256), "p", false}, {"u", strings.Repeat("p", 256), false},
	} {
		if (validateOwnedSOCKSCredentials(f.user, f.pass) == nil) != f.ok {
			t.Fatal("SOCKS credential policy")
		}
	}
}
