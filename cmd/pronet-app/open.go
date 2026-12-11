package main

import "github.com/wailsapp/wails/v2/pkg/runtime"

// openURL: uygulama artık kullanıcının kendisi olarak çalışır; tarayıcı doğrudan açılır.
func (a *App) openURL(u string) { runtime.BrowserOpenURL(a.ctx, u) }
