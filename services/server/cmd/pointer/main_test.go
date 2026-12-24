package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAlive(t *testing.T) {
	status := http.StatusOK
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	defer s.Close()
	if err := alive(s.URL); err != nil {
		t.Fatal(err)
	}
	status = http.StatusServiceUnavailable
	if alive(s.URL) == nil {
		t.Fatal("503 counted as live")
	}
	s.Close()
	if alive(s.URL) == nil {
		t.Fatal("closed port counted as live")
	}
}
