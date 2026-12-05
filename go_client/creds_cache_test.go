package main

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRefreshUsesSourceExpiry(t *testing.T) {
	var cache StreamCredentialsCache
	var calls atomic.Int32
	source := func(context.Context, string, int) (TurnCredentials, error) {
		n := calls.Add(1)
		return TurnCredentials{Username: fmt.Sprint(n), Password: "local", ServerAddrs: []string{"127.0.0.1:3478"}, ExpiresAt: time.Now().Add(time.Hour)}, nil
	}
	read := func(want string) {
		t.Helper()
		user, _, _, err := cache.getOrRefresh(context.Background(), "local", 0, source)
		if err != nil || user != want {
			t.Errorf("user=%q err=%v, want %q", user, err, want)
		}
	}
	read("1")
	cache.creds.ExpiresAt = time.Now().Add(-time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); read("2") }()
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Fatalf("source calls=%d", calls.Load())
	}
}

func TestRejectExpiredSourceCredentials(t *testing.T) {
	var cache StreamCredentialsCache
	_, _, _, err := cache.getOrRefresh(context.Background(), "local", 0, func(context.Context, string, int) (TurnCredentials, error) {
		return TurnCredentials{Username: "expired", Password: "local", ServerAddrs: []string{"localhost"}, ExpiresAt: time.Now().Add(-time.Minute)}, nil
	})
	if err == nil || cache.creds.Username != "" {
		t.Fatal("expired credentials accepted")
	}
}
