package tlsfront

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []struct {
		typ  byte
		body []byte
	}{
		{TypePing, nil},
		{TypePong, []byte("hola")},
		{TypeEcho, []byte("x")},
		{TypeLen, EncodeLenRequest(10 << 20)},
		{TypeHost, []byte("media.cdn.example")},
		{TypeEcho, bytes.Repeat([]byte{0xff}, 4096)},
	}
	var buf bytes.Buffer
	for _, c := range cases {
		if err := WriteFrame(&buf, c.typ, c.body); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
	}
	for i, c := range cases {
		f, err := ReadFrame(&buf, 0)
		if err != nil {
			t.Fatalf("case %d: ReadFrame: %v", i, err)
		}
		if f.Type != c.typ {
			t.Fatalf("case %d: type %d, want %d", i, f.Type, c.typ)
		}
		if !bytes.Equal(f.Body, c.body) {
			t.Fatalf("case %d: body %q, want %q", i, f.Body, c.body)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("%d bytes left in the buffer", buf.Len())
	}
}

func TestFrameHeaderLayout(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeEcho, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	want := []byte{TypeEcho, 0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("wire bytes %v, want %v", buf.Bytes(), want)
	}
}

func TestReadFrameTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeEcho, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(&buf, 10); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err %v, want ErrBodyTooLarge", err)
	}
}

func TestReadFrameTruncated(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader(nil), 0); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream: err %v, want io.EOF", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{1, 0, 0}), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short header: err %v, want io.ErrUnexpectedEOF", err)
	}
	full := append([]byte{TypeEcho, 0, 0, 0, 5}, 'a', 'b')
	if _, err := ReadFrame(bytes.NewReader(full), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short body: err %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestWriteHeaderStream(t *testing.T) {
	payload := bytes.Repeat([]byte("z"), 1000)
	var buf bytes.Buffer
	if err := WriteHeader(&buf, TypeData, uint32(len(payload))); err != nil {
		t.Fatal(err)
	}
	buf.Write(payload)

	br := bufio.NewReader(&buf)
	typ, n, err := ReadHeader(br)
	if err != nil {
		t.Fatal(err)
	}
	if typ != TypeData || n != 1000 {
		t.Fatalf("got type %d length %d", typ, n)
	}
	got := make([]byte, n)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

func TestLenRequest(t *testing.T) {
	body := EncodeLenRequest(1234)
	if len(body) != 4 {
		t.Fatalf("body length %d, want 4", len(body))
	}
	if binary.BigEndian.Uint32(body) != 1234 {
		t.Fatalf("encoded %d, want 1234", binary.BigEndian.Uint32(body))
	}
	n, err := DecodeLenRequest(body)
	if err != nil || n != 1234 {
		t.Fatalf("DecodeLenRequest = %d, %v", n, err)
	}
	if _, err := DecodeLenRequest([]byte{1, 2}); err == nil {
		t.Fatal("short body accepted")
	}
}
