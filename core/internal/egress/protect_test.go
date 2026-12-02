package egress

import (
	"errors"
	"syscall"
	"testing"
)

type testRawConn struct{ fd uintptr }

func (c testRawConn) Control(fn func(uintptr)) error { fn(c.fd); return nil }
func (testRawConn) Read(func(uintptr) bool) error    { return errors.New("unused") }
func (testRawConn) Write(func(uintptr) bool) error   { return errors.New("unused") }

func TestProtectSocketOptionalWhenVPNProtectionNotRequired(t *testing.T) {
	SetSocketProtector(nil)
	SetSocketProtectionRequired(false)
	if err := protectSocket(testRawConn{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProtectSocketFailsClosedWhenProtectorMissing(t *testing.T) {
	SetSocketProtector(nil)
	SetSocketProtectionRequired(true)
	if err := protectSocket(testRawConn{}); err == nil {
		t.Fatal("expected missing protector to fail")
	}
	SetSocketProtectionRequired(false)
}

func TestProtectSocketCallsAndroidProtector(t *testing.T) {
	const wantFD = 73
	var gotFD int
	SetSocketProtector(func(fd int) bool {
		gotFD = fd
		return true
	})
	SetSocketProtectionRequired(true)
	defer func() {
		SetSocketProtector(nil)
		SetSocketProtectionRequired(false)
	}()
	if err := protectSocket(testRawConn{fd: wantFD}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotFD != wantFD {
		t.Fatalf("protected fd=%d, want %d", gotFD, wantFD)
	}
}

func TestProtectSocketRejectsAndroidProtectionFailure(t *testing.T) {
	SetSocketProtector(func(int) bool { return false })
	SetSocketProtectionRequired(true)
	defer func() {
		SetSocketProtector(nil)
		SetSocketProtectionRequired(false)
	}()
	if err := protectSocket(testRawConn{fd: 9}); err == nil {
		t.Fatal("expected VpnService.protect failure")
	}
}

var _ syscall.RawConn = testRawConn{}
