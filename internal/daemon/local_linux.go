//go:build linux

package daemon

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"

	"pronetworkmanager/internal/client"
)

// SocketPath, servisin yerel soketidir.
const SocketPath = "/run/" + ServiceName + "/pnm.sock"

// DataDir, servisin durum klasörüdür (systemd StateDirectory).
func DataDir() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return d
	}
	return "/var/lib/" + ServiceName
}

func socketPath() string {
	if d := os.Getenv("RUNTIME_DIRECTORY"); d != "" {
		return filepath.Join(d, "pnm.sock")
	}
	return SocketPath
}

type unixListener struct{ *net.UnixListener }

// listen, herkesin bağlanabildiği soketi açar; kim olduğu her bağlantıda çekirdekten
// (SO_PEERCRED) okunur, yetkiler ona göre verilir.
func listen(string) (net.Listener, error) {
	p := socketPath()
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.Remove(p)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(p, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return unixListener{ln}, nil
}

func (l unixListener) Accept() (net.Conn, error) {
	c, err := l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	ic := &identConn{Conn: c}
	ic.id, ic.err = peerIdentity(c)
	return ic, nil
}

func peerIdentity(c *net.UnixConn) (Identity, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return Identity{}, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Identity{}, err
	}
	if serr != nil {
		return Identity{}, serr
	}
	id := Identity{Key: fmt.Sprintf("uid:%d", cred.Uid), UID: cred.Uid, Name: fmt.Sprint(cred.Uid), Admin: cred.Uid == 0}
	if u, err := user.LookupId(fmt.Sprint(cred.Uid)); err == nil {
		id.Name = u.Username
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				if gr, err := user.LookupGroupId(g); err == nil && slices.Contains([]string{"sudo", "wheel", "admin"}, gr.Name) {
					id.Admin = true
				}
			}
		}
	}
	return id, nil
}

func dial() (net.Conn, error) { return net.Dial("unix", SocketPath) }

// migrateLegacy: Linux'ta eski durum dosyası (/root altında) kurulum betiğince taşınır;
// servis /root'u okuyamaz.
func migrateLegacy() *client.State { return nil }
