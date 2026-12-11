//go:build windows

package daemon

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// IsService, Windows servis yöneticisi tarafından mı başlatıldığımızı söyler.
func IsService() bool {
	ok, _ := svc.IsWindowsService()
	return ok
}

type handler struct{ d *Daemon }

// RunService, servisi Windows servis yöneticisi altında çalıştırır.
func RunService(d *Daemon) error { return svc.Run(ServiceName, handler{d}) }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.d.Run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			case svc.SessionChange:
				if c.EventData == 0 {
					continue
				}
				n := *(**windows.WTSSESSION_NOTIFICATION)(unsafe.Pointer(&c.EventData))
				switch c.EventType {
				case windows.WTS_SESSION_LOGOFF:
					h.d.SessionEnded(n.SessionID, false)
				case windows.WTS_CONSOLE_CONNECT:
					h.d.SessionEnded(n.SessionID, true)
				}
			}
		}
	}
}

// Install, servisi kaydeder ve başlatır: SYSTEM olarak, otomatik başlar, çökerse
// yeniden başlar. Token'ına yalnızca gereken yetkiler verilir.
func Install(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(ServiceName); err == nil {
		s.Close()
		Uninstall()
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		DisplayName:  "Pro Network Manager",
		Description:  "Bu bilgisayarı ProNet ağlarına bağlar (Pro Technologies).",
		StartType:    mgr.StartAutomatic,
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		Dependencies: []string{"Nsi", "TcpIp"},
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "daemon")
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 24*3600)
	if err := setRequiredPrivileges(s.Handle, []string{
		"SeLoadDriverPrivilege",   // Wintun sürücüsü
		"SeImpersonatePrivilege",  // istemci kimliği
		"SeChangeNotifyPrivilege", // dosya erişimi
		"SeCreateGlobalPrivilege", // genel nesneler
		"SeAuditPrivilege",
		"SeSecurityPrivilege", // klasör ACL'si
	}); err != nil {
		return fmt.Errorf("servis yetkileri ayarlanamadı: %w", err)
	}
	return s.Start()
}

func setRequiredPrivileges(h windows.Handle, privs []string) error {
	var buf []uint16
	for _, p := range privs {
		u, _ := windows.UTF16FromString(p)
		buf = append(buf, u...)
	}
	buf = append(buf, 0)
	info := struct{ privs *uint16 }{&buf[0]}
	return windows.ChangeServiceConfig2(h, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&info)))
}

// Uninstall, servisi durdurur ve kaldırır.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // zaten yok
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		for i := 0; i < 100 && st.State != svc.Stopped; i++ {
			time.Sleep(200 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	}
	return s.Delete()
}
