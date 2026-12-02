package main

import (
	"errors"
	"testing"
)

func TestIsVkAnonDisabledError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		// Реальные ответы VK от 02.12.2026.
		{errors.New("step=step2 messages.getCallPreview kind=vk_api: error_code=960 Call requires auth: anonymous calls are disabled"), true},
		{&CallUnavailableError{Code: 9005, Message: "Call requires auth: anonymous calls are disabled"}, true},
		{errors.New("error_code=960"), true},
		{errors.New("error_code=9600 something"), false},
		{&CallUnavailableError{Code: 9000, Message: "Call not found"}, false},
		{&CallUnavailableError{Code: 951, Message: "call not found"}, false},
		{errors.New("captcha_required"), false},
	}
	for _, c := range cases {
		if got := isVkAnonDisabledError(c.err); got != c.want {
			t.Errorf("isVkAnonDisabledError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestClassifyHashCheckAnonDisabled(t *testing.T) {
	err := &CallUnavailableError{Code: 9005, Message: "Call requires auth: anonymous calls are disabled"}
	status, _ := classifyHashCheckError(err)
	if status != "auth" {
		t.Fatalf("status = %q, want auth", status)
	}
	status, _ = classifyHashCheckError(&CallUnavailableError{Code: 9000, Message: "Call not found"})
	if status != "dead" {
		t.Fatalf("dead call status = %q, want dead", status)
	}
}
