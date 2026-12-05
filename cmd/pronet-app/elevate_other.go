//go:build !windows

package main

// Linux/macOS'ta uygulama sudo ile başlatılmalı; burada ayrıca bir şey yapılmaz.
func ensureAdmin() bool { return false }
