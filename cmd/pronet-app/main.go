// pronet-app: Pro Network Manager masaüstü uygulaması (Wails).
// Bu cihazı ProNet'e bağlar/keser, durumu ve eşleri gösterir, bu cihazın bloğunu değiştirir.
// Ağı ProNetworkManager servisi (internal/daemon) yönetir; bu uygulama yetkisiz çalışır
// ve servise yerel bağlantıdan konuşur.
package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
)

//go:embed all:frontend
var assets embed.FS

//go:embed icon.png
var icon []byte

func main() {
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
		Linux:            &linux.Options{Icon: icon, ProgramName: "ProNetworkManager"},
	})
	if err != nil {
		log.Fatal(err)
	}
}
