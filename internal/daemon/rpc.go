package daemon

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

// Yerel bağlantı protokolü: istemci tek satır JSON istek yazar, servis tek satır JSON
// yanıt yazıp bağlantıyı kapatır. (Windows'ta senkron named pipe'ta aynı anda okuma ve
// yazma yapılamadığı için HTTP yerine bu basit biçim kullanılır.)
type request struct {
	Method string            `json:"method"`
	Args   []json.RawMessage `json:"args"`
}

type response struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// identConn, kimliği bağlantıyı kabul ederken okunmuş bir bağlantıdır.
type identConn struct {
	net.Conn
	id  Identity
	err error
}

func (d *Daemon) serveConn(c net.Conn) {
	defer c.Close()
	ic, ok := c.(*identConn)
	if !ok || ic.err != nil {
		if ok {
			log.Printf("isteği yapan kullanıcı belirlenemedi: %v", ic.err)
		}
		writeResp(c, nil, errors.New("kimlik belirlenemedi"))
		return
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReaderSize(io.LimitReader(c, 1<<20), 64<<10).ReadBytes('\n')
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		writeResp(c, nil, errors.New("geçersiz istek"))
		return
	}
	res, err := d.dispatch(ic.id, req)
	writeResp(c, res, err)
}

func writeResp(w io.Writer, res any, err error) {
	var r response
	if err != nil {
		r.Error = err.Error()
	} else if res != nil {
		r.Result, _ = json.Marshal(res)
	}
	b, _ := json.Marshal(r)
	w.Write(append(b, '\n'))
}

func (d *Daemon) dispatch(id Identity, req request) (any, error) {
	arg := func(i int, v any) error {
		if i >= len(req.Args) {
			return fmt.Errorf("%s: eksik bağımsız değişken", req.Method)
		}
		return json.Unmarshal(req.Args[i], v)
	}
	var s1, s2, s3 string
	var b bool
	switch req.Method {
	case "Status":
		return d.Status(id), nil
	case "Login":
		return d.Login(id)
	case "CancelLogin":
		d.CancelLogin(id)
		return nil, nil
	case "Account":
		return d.Account(id)
	case "UseNetwork":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return nil, d.UseNetwork(id, s1)
	case "CreateNetwork":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return d.CreateNetwork(id, s1)
	case "AcceptInvite":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return nil, d.AcceptInvite(id, s1)
	case "Network":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return d.Network(id, s1)
	case "Manage":
		var body map[string]any
		if err := errors.Join(arg(0, &s1), arg(1, &s2), arg(2, &s3), arg(3, &body)); err != nil {
			return nil, err
		}
		return nil, d.Manage(id, s1, s2, s3, body)
	case "Logout":
		return nil, d.Logout(id)
	case "LeaveNetwork":
		return nil, d.LeaveNetwork(id)
	case "Connect":
		return nil, d.Connect(id)
	case "Disconnect":
		return nil, d.Disconnect(id)
	case "SetBlock":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return d.SetBlock(id, s1)
	case "SetVPNServer":
		if err := arg(0, &b); err != nil {
			return nil, err
		}
		return nil, d.SetVPNServer(id, b)
	case "UseVPN":
		if err := arg(0, &s1); err != nil {
			return nil, err
		}
		return nil, d.UseVPN(id, s1)
	case "SetKillSwitch":
		if err := arg(0, &b); err != nil {
			return nil, err
		}
		return nil, d.SetKillSwitch(id, b)
	case "SetForce":
		if err := errors.Join(arg(0, &s1), arg(1, &b)); err != nil {
			return nil, err
		}
		return nil, d.SetForce(id, s1, b)
	}
	return nil, fmt.Errorf("bilinmeyen işlem: %s", req.Method)
}

// ErrNotRunning, servise ulaşılamadığında döner.
var ErrNotRunning = errors.New(ServiceName + " servisi çalışmıyor")

// Call, servisteki bir işlemi çağırır; sonucu out'a (nil olabilir) yazar.
func Call(method string, out any, args ...any) error {
	c, err := dial()
	if err != nil {
		return ErrNotRunning
	}
	defer c.Close()
	req := request{Method: method}
	for _, a := range args {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		req.Args = append(req.Args, b)
	}
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("servisten yanıt alınamadı: %w", err)
	}
	var r response
	if err := json.Unmarshal(line, &r); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if out != nil && len(r.Result) > 0 {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}
