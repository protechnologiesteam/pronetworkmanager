// pronet-app: Pro Network Manager masaüstü uygulaması (Wails).
// Bu cihazı ProNet'e bağlar/keser, durumu ve eşleri gösterir, bu cihazın bloğunu değiştirir.
// Ağ mantığının tamamı internal/client'tadır; bu paket yalnızca pencere ve bağlamadır.
package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend
var assets embed.FS

func main() {
	if relaunched := ensureAdmin(); relaunched {
		return // yönetici olarak yeniden başlatıldı
	}
	app := newApp()
	err := wails.Run(&options.App{
		Title:            "Pro Network Manager",
		Width:            440,
		Height:           700,
		MinWidth:         380,
		MinHeight:        560,
		BackgroundColour: &options.RGBA{R: 13, G: 17, B: 23, A: 255},
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind:             []interface{}{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
