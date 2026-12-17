package main

import (
	"log"
	"path/filepath"

	"github.com/ch1y1z1/luci-shell/internal/core"
	shellui "github.com/ch1y1z1/luci-shell/internal/ui"
	"github.com/egoist/mygo"
)

func main() {
	mygo.App.SetName("LuCI Shell")
	if mygo.App.Version() == "" {
		mygo.App.SetVersion("1.1.0")
	}

	dataDir, err := mygo.App.Path(mygo.PathUserData)
	if err != nil {
		log.Fatalf("resolve user data path: %v", err)
	}

	secrets := shellui.NewMyGoSecretStore()
	store, err := core.OpenConfigStore(filepath.Join(dataDir, "devices.json"), secrets)
	if err != nil {
		log.Fatalf("open config store: %v", err)
	}

	app := shellui.NewApp(store)
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
