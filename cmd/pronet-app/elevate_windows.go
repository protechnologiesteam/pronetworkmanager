//go:build windows

package main

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// ensureAdmin: ProNet ağ arayüzü oluşturduğu için yönetici yetkisi gerekir.
// Yönetici değilsek kendimizi "runas" ile (UAC sorarak) yeniden başlatır ve true döneriz.
func ensureAdmin() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	cwd, _ := os.Getwd()
	dir, _ := windows.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, args, dir, windows.SW_NORMAL); err != nil {
		return false // kullanıcı reddettiyse yetkisiz devam et; bağlanırken hata gösterilir
	}
	return true
}
