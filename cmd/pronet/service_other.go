//go:build !windows

package main

import "errors"

func cmdService([]string) error {
	return errors.New("Linux'ta servis paketle kurulur: sudo systemctl enable --now ProNetworkManager")
}
