// main.go
package main

import (
	"flag"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"tplinkc64/router"
)

func init() {
	// https://github.com/golang/go/issues/68762
	// Set GODEBUG to allow RSA keys smaller than 1024 bits.
	os.Setenv("GODEBUG", os.Getenv("GODEBUG")+",rsa1024min=0")
}

func main() {

	var (
		host     string
		password string
	)

	// Configure zerolog for console output.
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})

	// Load configuration from flags.
	flag.StringVar(&host, "host", "192.168.0.1", "Router's IP address or hostname")
	flag.StringVar(&password, "password", "", "Router's password")
	flag.Parse()

	if password == "" {
		log.Fatal().Msg("Password is required. Use the -password flag.")
	}

	// Create a new router client.
	routerClient := router.NewTplinkC80Router(host, password, log.Logger)

	// Defer logout to ensure it runs at the end.
	defer func() {
		if err := routerClient.Logout(); err != nil {
			log.Error().Err(err).Msg("Final logout error")
		}
	}()

	// Authorize with the router.
	if err := routerClient.Authorize(); err != nil {
		log.Fatal().Err(err).Msg("Fatal error during authorization")
	}

	// Reboot the router.
	if err := routerClient.Reboot(); err != nil {
		log.Fatal().Err(err).Msg("Fatal error during reboot")
	}
}
