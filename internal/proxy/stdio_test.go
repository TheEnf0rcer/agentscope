package proxy

import (
	"encoding/json"
	"testing"
)

func TestStdioNotificationTargetsByProgressToken(t *testing.T) {
	waiter := func(token string) *stdioWaiter {
		return &stdioWaiter{notif: make(chan json.RawMessage, 1), progressToken: progressTokenKey(json.RawMessage(token))}
	}
	a := waiter(`"tok-a"`)
	b := waiter(`"tok-b"`)
	noToken := waiter(``)
	numeric := waiter(`7`)
	waiters := map[string]*stdioWaiter{"1": a, "2": b, "3": noToken, "4": numeric}

	targets := stdioNotificationTargets(waiters, json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"tok-a","progress":1}}`))
	if len(targets) != 1 || targets[0] != a.notif {
		t.Fatalf("progressToken tok-a targets = %d, want only waiter a", len(targets))
	}
	// Numeric and string tokens are distinct.
	targets = stdioNotificationTargets(waiters, json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"7"}}`))
	if len(targets) != 0 {
		t.Fatalf("string token 7 targets = %d, want 0 (only numeric token 7 is registered)", len(targets))
	}
	targets = stdioNotificationTargets(waiters, json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":7}}`))
	if len(targets) != 1 || targets[0] != numeric.notif {
		t.Fatalf("numeric token 7 targets = %d, want only the numeric-token waiter", len(targets))
	}
	// A token that matches no waiter goes nowhere.
	targets = stdioNotificationTargets(waiters, json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"tok-unknown"}}`))
	if len(targets) != 0 {
		t.Fatalf("unknown token targets = %d, want 0", len(targets))
	}
	// A notification without a token is broadcast to every waiter.
	targets = stdioNotificationTargets(waiters, json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello"}}`))
	if len(targets) != len(waiters) {
		t.Fatalf("untargeted notification targets = %d, want %d", len(targets), len(waiters))
	}
}
