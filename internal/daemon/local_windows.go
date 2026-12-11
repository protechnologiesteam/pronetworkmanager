//go:build windows

package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pronetworkmanager/internal/client"
)

// PipeName, servisin yerel bağlantı noktasıdır.
const PipeName = `\\.\pipe\` + ServiceName

// DataDir, servisin durum klasörüdür: C:\ProgramData\ProNetworkManager.
func DataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, ServiceName)
}

// protectDir, klasörü yalnızca SYSTEM'e ve yöneticilere açar (üst klasörden izin almaz).
func protectDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

type pipeListener struct {
	sa     *windows.SecurityAttributes
	mu     sync.Mutex
	closed bool
}

// listen, etkileşimli oturum açmış kullanıcıların bağlanabildiği pipe'ı açar; uzak
// bağlantılar reddedilir. Kim olduğu her bağlantıda istemci sürecinin token'ından okunur.
func listen(dir string) (net.Listener, error) {
	if err := protectDir(dir); err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)")
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return &pipeListener{sa: sa}, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	for {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, l.sa)
		if err != nil {
			return nil, err
		}
		err = windows.ConnectNamedPipe(h, nil)
		l.mu.Lock()
		closed := l.closed
		l.mu.Unlock()
		if closed {
			windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			windows.CloseHandle(h)
			continue
		}
		ic := &identConn{Conn: &pipeConn{f: os.NewFile(uintptr(h), PipeName)}}
		ic.id, ic.err = pipeIdentity(h)
		return ic, nil
	}
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	if c, err := dial(); err == nil { // bekleyen ConnectNamedPipe'ı uyandır
		c.Close()
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return PipeName }

// pipeConn, senkron pipe tutamacını net.Conn gibi gösterir (zaman aşımı yok sayılır).
type pipeConn struct{ f *os.File }

func (c *pipeConn) Read(b []byte) (int, error)       { return c.f.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error)      { return c.f.Write(b) }
func (c *pipeConn) Close() error                     { return c.f.Close() }
func (c *pipeConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (c *pipeConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

func pipeIdentity(h windows.Handle) (Identity, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(h, &pid); err != nil {
		return Identity{}, err
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Identity{}, err
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return Identity{}, err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return Identity{}, err
	}
	id := Identity{Key: tu.User.Sid.String(), Name: tu.User.Sid.String()}
	if acc, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
		id.Name = acc
		if dom != "" {
			id.Name = dom + `\` + acc
		}
	}
	windows.ProcessIdToSessionId(pid, &id.Session)
	// Yönetici: Administrators grubunda (UAC yüzünden "yalnızca reddet" olsa da).
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if groups, err := tok.GetTokenGroups(); err == nil && admins != nil {
		for _, g := range groups.AllGroups() {
			if windows.EqualSid(g.Sid, admins) {
				id.Admin = true
			}
		}
	}
	if tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		id.Admin = true
	}
	return id, nil
}

func dial() (net.Conn, error) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		f, err := os.OpenFile(PipeName, os.O_RDWR, 0)
		if err == nil {
			return &pipeConn{f: f}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// migrateLegacy: eski durum taşınmaz; her kurulum temiz başlar (hiçbir hesap ya da
// cihaz anahtarı açık kalmaz).
func migrateLegacy() *client.State { return nil }
