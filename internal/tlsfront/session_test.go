package tlsfront

import (
	"net"
	"testing"
	"time"
)

// pipeServer answers one len request with size bytes. It sends chunk bytes,
// sleeps gap between chunks, sends chunks times, then sleeps hold without
// sending anything more. It returns the client end of the pipe.
func pipeServer(t *testing.T, size uint32, chunks int, chunk int, gap, hold time.Duration) Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		defer server.Close()
		f, err := ReadFrame(server, DefaultMaxBody)
		if err != nil {
			return
		}
		if f.Type != TypeLen {
			t.Errorf("server got %s, want len", Name(f.Type))
			return
		}
		if err := WriteHeader(server, TypeData, size); err != nil {
			return
		}
		payload := make([]byte, chunk)
		for i := 0; i < chunks; i++ {
			if size == 0 {
				break
			}
			n := chunk
			if uint32(n) > size {
				n = int(size)
			}
			if _, err := server.Write(payload[:n]); err != nil {
				return
			}
			size -= uint32(n)
			time.Sleep(gap)
		}
		// Keep the connection open but silent, like a stalled line.
		time.Sleep(hold)
	}()
	return client
}

// TestTransferStopsAtDur checks that the total duration ends the transfer with
// stop "dur" and no error, not with an i/o timeout.
func TestTransferStopsAtDur(t *testing.T) {
	c := pipeServer(t, 1<<20, 1, 1024, 0, 3*time.Second)
	res := Transfer(c, 1<<20, 300*time.Millisecond, 2*time.Second, nil)
	if res.Stop != StopDur {
		t.Fatalf("stop = %q, want %q (error %q)", res.Stop, StopDur, res.Error)
	}
	if res.Error != "" {
		t.Fatalf("error = %q, want empty", res.Error)
	}
	if res.Complete {
		t.Fatal("complete = true, want false")
	}
	if res.Bytes != 1024 {
		t.Fatalf("bytes = %d, want 1024", res.Bytes)
	}
	if res.ElapsedS < 0.25 || res.ElapsedS > 1.5 {
		t.Fatalf("elapsed = %.2f s, want about 0.3", res.ElapsedS)
	}
}

// TestTransferStopsOnIdle checks that a silent line ends the transfer with
// stop "idle" before the total duration.
func TestTransferStopsOnIdle(t *testing.T) {
	c := pipeServer(t, 1<<20, 1, 1024, 0, 2*time.Second)
	res := Transfer(c, 1<<20, 3*time.Second, 200*time.Millisecond, nil)
	if res.Stop != StopIdle {
		t.Fatalf("stop = %q, want %q (error %q)", res.Stop, StopIdle, res.Error)
	}
	if res.Error != "" {
		t.Fatalf("error = %q, want empty", res.Error)
	}
}

// TestTransferSlowLineCountsBytes checks that a slow sender is counted byte by
// byte and finishes complete, with progress reports.
func TestTransferSlowLineCountsBytes(t *testing.T) {
	const total = 60 * 1024
	c := pipeServer(t, total, 60, 1024, 20*time.Millisecond, 200*time.Millisecond)
	var reports int
	res := Transfer(c, total, 5*time.Second, 500*time.Millisecond, func(p TransferResult) {
		if p.Stop == "" {
			reports++
		}
	})
	if res.Stop != StopComplete {
		t.Fatalf("stop = %q, want %q (error %q)", res.Stop, StopComplete, res.Error)
	}
	if res.Bytes != total {
		t.Fatalf("bytes = %d, want %d", res.Bytes, total)
	}
	if !res.Complete {
		t.Fatal("complete = false, want true")
	}
	if reports == 0 {
		t.Fatal("no progress report")
	}
	if res.MBps <= 0 {
		t.Fatalf("rate = %.3f MiB/s, want > 0", res.MBps)
	}
}

// TestTransferRealError checks that a closed connection is a real error and
// is not reported as dur or idle.
func TestTransferRealError(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		f, err := ReadFrame(server, DefaultMaxBody)
		if err != nil || f.Type != TypeLen {
			server.Close()
			return
		}
		WriteHeader(server, TypeData, 4096)
		server.Write(make([]byte, 100))
		server.Close()
	}()
	res := Transfer(client, 4096, 3*time.Second, time.Second, nil)
	if res.Stop != StopError {
		t.Fatalf("stop = %q, want %q", res.Stop, StopError)
	}
	if res.Error == "" {
		t.Fatal("error is empty, want a message")
	}
}
