package tlsfront

import (
	"errors"
	"fmt"
	"io"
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

// TransferResult is the result of the throughput round.
type TransferResult struct {
	Wanted   int64   `json:"wanted_bytes"`
	Bytes    int64   `json:"bytes"`
	ElapsedS float64 `json:"seconds"`
	MBps     float64 `json:"mib_per_sec"`
	Bitps    float64 `json:"mbit_per_sec"`
	Complete bool    `json:"complete"`
	Error    string  `json:"error,omitempty"`
}

// Transfer asks for n bytes of padding and reads them for at most dur.
// It stops at the deadline and reports the bytes it really got.
func Transfer(c Conn, n uint32, dur time.Duration) TransferResult {
	res := TransferResult{Wanted: int64(n)}
	if err := c.SetWriteDeadline(time.Now().Add(dur)); err != nil {
		res.Error = "write deadline: " + err.Error()
		return res
	}
	if err := WriteFrame(c, TypeLen, EncodeLenRequest(n)); err != nil {
		res.Error = "write request: " + err.Error()
		return res
	}
	start := time.Now()
	deadline := start.Add(dur)
	if err := c.SetReadDeadline(deadline); err != nil {
		res.Error = "read deadline: " + err.Error()
		return res
	}
	typ, size, err := ReadHeader(c)
	if err != nil {
		res.Error = "read header: " + err.Error()
		res.ElapsedS = time.Since(start).Seconds()
		return res
	}
	if typ != TypeData {
		res.Error = fmt.Sprintf("reply type %s, want data", Name(typ))
		res.ElapsedS = time.Since(start).Seconds()
		return res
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
		got += int64(read)
		if rerr != nil {
			res.ElapsedS = time.Since(start).Seconds()
			if errors.Is(rerr, io.EOF) {
				res.Error = "server closed the connection"
			} else {
				res.Error = rerr.Error()
			}
			break
		}
		if time.Now().After(deadline) {
			res.ElapsedS = time.Since(start).Seconds()
			res.Error = "deadline reached"
			break
		}
	}
	res.Bytes = got
	res.ElapsedS = time.Since(start).Seconds()
	res.Complete = got >= int64(size)
	if res.ElapsedS > 0 {
		res.MBps = float64(got) / res.ElapsedS / (1 << 20)
		res.Bitps = float64(got) * 8 / res.ElapsedS / 1e6
	}
	return res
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
