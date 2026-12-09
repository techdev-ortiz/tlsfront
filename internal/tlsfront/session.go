package tlsfront

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Conn is the part of net.Conn the tests need.
type Conn interface {
	io.Reader
	io.Writer
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// PingResult is the result of the ping round.
type PingResult struct {
	Sent    int           `json:"sent"`
	OK      int           `json:"ok"`
	Min     time.Duration `json:"-"`
	Avg     time.Duration `json:"-"`
	Max     time.Duration `json:"-"`
	MinMS   float64       `json:"min_ms"`
	AvgMS   float64       `json:"avg_ms"`
	MaxMS   float64       `json:"max_ms"`
	Errors  []string      `json:"errors,omitempty"`
	samples []time.Duration
}

// Ping sends count ping frames with the same body and measures the RTT of
// every answered one. Each try uses at most timeout.
func Ping(c Conn, count, size int, timeout time.Duration) PingResult {
	res := PingResult{Sent: count}
	if size < 0 {
		size = 0
	}
	body := make([]byte, size)
	for i := 0; i < count; i++ {
		if i < len(body) {
			body[i] = byte(i)
		}
		start := time.Now()
		if err := c.SetWriteDeadline(start.Add(timeout)); err != nil {
			res.Errors = append(res.Errors, "write deadline: "+err.Error())
			continue
		}
		if err := WriteFrame(c, TypePing, body); err != nil {
			res.Errors = append(res.Errors, "write: "+err.Error())
			continue
		}
		if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			res.Errors = append(res.Errors, "read deadline: "+err.Error())
			continue
		}
		f, err := ReadFrame(c, DefaultMaxBody)
		if err != nil {
			res.Errors = append(res.Errors, "read: "+err.Error())
			continue
		}
		rtt := time.Since(start)
		if f.Type != TypePong {
			res.Errors = append(res.Errors, fmt.Sprintf("reply type %s, want pong", Name(f.Type)))
			continue
		}
		if len(f.Body) != len(body) || string(f.Body) != string(body) {
			res.Errors = append(res.Errors, "reply body mismatch")
			continue
		}
		res.OK++
		res.samples = append(res.samples, rtt)
	}
	res.summarize()
	return res
}

func (r *PingResult) summarize() {
	if len(r.samples) == 0 {
		return
	}
	min, max := r.samples[0], r.samples[0]
	var sum time.Duration
	for _, d := range r.samples {
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
		sum += d
	}
	r.Min, r.Max = min, max
	r.Avg = sum / time.Duration(len(r.samples))
	r.MinMS = ms(min)
	r.AvgMS = ms(r.Avg)
	r.MaxMS = ms(max)
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

// Stop reasons of a transfer.
const (
	StopComplete = "complete" // all requested bytes arrived
	StopDur      = "dur"      // the total duration ran out; not a network error
	StopIdle     = "idle"     // no byte arrived during the idle window
	StopError    = "error"    // a real network error
)

// TransferResult is the result of the throughput round.
type TransferResult struct {
	Wanted   int64   `json:"wanted_bytes"`
	Bytes    int64   `json:"bytes"`
	ElapsedS float64 `json:"seconds"`
	MBps     float64 `json:"mib_per_sec"`
	Bitps    float64 `json:"mbit_per_sec"`
	Complete bool    `json:"complete"`
	Stop     string  `json:"stop"`
	IdleS    float64 `json:"last_gap_seconds"`
	Error    string  `json:"error,omitempty"`
}

func (r *TransferResult) refreshRate() {
	if r.ElapsedS > 0 {
		r.MBps = float64(r.Bytes) / r.ElapsedS / (1 << 20)
		r.Bitps = float64(r.Bytes) * 8 / r.ElapsedS / 1e6
	}
}

// Transfer asks for n bytes of padding and reads them.
//
// It stops when one of these happens first:
//   - all bytes arrived: Stop is "complete";
//   - dur passed since the request: Stop is "dur" and there is no error;
//   - idle passed without a single new byte: Stop is "idle";
//   - the connection failed: Stop is "error" and Error says why.
//
// progress, when not nil, is called about once per second with a snapshot.
func Transfer(c Conn, n uint32, dur, idle time.Duration, progress func(TransferResult)) TransferResult {
	res := TransferResult{Wanted: int64(n)}
	finish := func(stop string, err error) TransferResult {
		res.Stop = stop
		if err != nil {
			res.Error = err.Error()
		}
		res.Complete = stop == StopComplete
		res.refreshRate()
		if progress != nil {
			progress(res)
		}
		return res
	}
	if dur <= 0 {
		dur = 40 * time.Second
	}
	if idle <= 0 {
		idle = 8 * time.Second
	}

	if err := c.SetWriteDeadline(time.Now().Add(idle)); err != nil {
		return finish(StopError, fmt.Errorf("write deadline: %w", err))
	}
	if err := WriteFrame(c, TypeLen, EncodeLenRequest(n)); err != nil {
		return finish(StopError, fmt.Errorf("write request: %w", err))
	}

	start := time.Now()
	deadline := start.Add(dur)
	nextReport := start.Add(time.Second)
	lastByte := start

	setRead := func() error {
		until := time.Now().Add(idle)
		if until.After(deadline) {
			until = deadline
		}
		return c.SetReadDeadline(until)
	}
	if err := setRead(); err != nil {
		return finish(StopError, fmt.Errorf("read deadline: %w", err))
	}
	typ, size, err := ReadHeader(c)
	if err != nil {
		res.ElapsedS = time.Since(start).Seconds()
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if !time.Now().Before(deadline) {
				return finish(StopDur, nil)
			}
			return finish(StopIdle, nil)
		}
		if errors.Is(err, io.EOF) {
			return finish(StopError, errors.New("server closed the connection"))
		}
		return finish(StopError, fmt.Errorf("read header: %w", err))
	}
	if typ != TypeData {
		res.ElapsedS = time.Since(start).Seconds()
		return finish(StopError, fmt.Errorf("reply type %s, want data", Name(typ)))
	}
	if int64(size) > int64(n) {
		size = n
	}

	buf := make([]byte, 64<<10)
	var got int64
	for got < int64(size) {
		want := int64(len(buf))
		if rest := int64(size) - got; rest < want {
			want = rest
		}
		read, rerr := c.Read(buf[:want])
		if read > 0 {
			got += int64(read)
			lastByte = time.Now()
		}
		if rerr != nil {
			res.Bytes = got
			res.ElapsedS = time.Since(start).Seconds()
			res.IdleS = time.Since(lastByte).Seconds()
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				if !time.Now().Before(deadline) {
					return finish(StopDur, nil)
				}
				return finish(StopIdle, nil)
			}
			if errors.Is(rerr, io.EOF) {
				return finish(StopError, errors.New("server closed the connection"))
			}
			return finish(StopError, rerr)
		}
		if !time.Now().Before(deadline) {
			res.Bytes = got
			res.ElapsedS = time.Since(start).Seconds()
			return finish(StopDur, nil)
		}
		if progress != nil && time.Now().After(nextReport) {
			nextReport = time.Now().Add(time.Second)
			snap := res
			snap.Bytes = got
			snap.ElapsedS = time.Since(start).Seconds()
			snap.IdleS = time.Since(lastByte).Seconds()
			snap.refreshRate()
			progress(snap)
		}
		if err := setRead(); err != nil {
			res.Bytes = got
			res.ElapsedS = time.Since(start).Seconds()
			return finish(StopError, fmt.Errorf("read deadline: %w", err))
		}
	}
	res.Bytes = got
	res.ElapsedS = time.Since(start).Seconds()
	res.IdleS = time.Since(lastByte).Seconds()
	return finish(StopComplete, nil)
}

// HostEcho sends a Host header value and waits for the echo. It is used to
// check that the server sees the Host we announce, which is the base of the
// domain fronting test in phase 2.
func HostEcho(c Conn, host string, timeout time.Duration) error {
	if err := c.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if err := WriteFrame(c, TypeHost, []byte(host)); err != nil {
		return err
	}
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	f, err := ReadFrame(c, DefaultMaxBody)
	if err != nil {
		return err
	}
	if f.Type != TypeHost {
		return fmt.Errorf("reply type %s, want host", Name(f.Type))
	}
	if string(f.Body) != host {
		return errors.New("server saw a different Host")
	}
	return nil
}
