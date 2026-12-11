//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"

	"pronetworkmanager/internal/daemon"
)

func cmdService(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet service install|uninstall")
	}
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := daemon.Install(exe); err != nil {
			return err
		}
		fmt.Println(daemon.ServiceName + " servisi kuruldu ve başlatıldı.")
	case "uninstall":
		if err := daemon.Uninstall(); err != nil {
			return err
		}
		fmt.Println(daemon.ServiceName + " servisi kaldırıldı.")
	default:
		return errors.New("kullanım: pronet service install|uninstall")
	}
	return nil
}
