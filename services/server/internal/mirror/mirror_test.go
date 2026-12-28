package mirror

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"
)

func TestHeaderAndUnpackRoundTrip(t *testing.T) {
	mod := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	meta := entry{Modified: &mod, Withdrawn: false}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal meta: %v", err)
	}

	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate writer: %v", err)
	}
	payload := []byte(`{"id":"CVE-2026-0001"}`)
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}

	buf := make([]byte, 10)
	binary.BigEndian.PutUint64(buf[:8], 42)
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(metaBytes)))
	buf = append(buf, metaBytes...)
	buf = append(buf, compressed.Bytes()...)

	ver, e, _, err := header(buf)
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	if ver != 42 || e.Modified == nil || !e.Modified.Equal(mod) {
		t.Fatalf("unexpected header: ver=%d entry=%+v", ver, e)
	}

	doc, err := unpack([]byte("CVE-2026-0001"), buf)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if doc.ID != "CVE-2026-0001" || string(doc.Raw) != string(payload) {
		t.Fatalf("unexpected doc: %+v", doc)
	}
}

func TestHeaderRejectsDamagedValues(t *testing.T) {
	if _, _, _, err := header([]byte("short")); err == nil {
		t.Fatalf("expected error for truncated header")
	}
	buf := make([]byte, 10)
	binary.BigEndian.PutUint16(buf[8:10], 500)
	if _, _, _, err := header(buf); err == nil {
		t.Fatalf("expected error when header length exceeds buffer")
	}
}
