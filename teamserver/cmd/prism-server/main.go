package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/prism-c2/teamserver/internal/api"
	"github.com/prism-c2/teamserver/internal/agents"
	"github.com/prism-c2/teamserver/internal/crypto"
	"github.com/prism-c2/teamserver/internal/listeners"
	"github.com/prism-c2/teamserver/internal/modules"
	"github.com/prism-c2/teamserver/internal/tasks"
	"golang.org/x/crypto/bcrypt"
)

// isValidUsername enforces a conservative allow-list for operator names: 1-32
// printable ASCII characters, no whitespace, no path-traversal or
// shell-meaningful punctuation. Keep this in sync with the teamserver's
// login + render paths so a malformed username is rejected at the
// boundary rather than producing unexpected behavior downstream.
func isValidUsername(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '\\', ':', ';', '"', '\'', '`', ',', '<', '>', '|', '&', '$', '(', ')', '{', '}':
			return false
		}
	}
	return true
}

func main() {
	httpsAddr := flag.String("https", ":443", "HTTPS listener address")
	dnsAddr := flag.String("dns", ":5353", "DNS listener address (use :53 only with CAP_NET_BIND_SERVICE or admin)")
	apiAddr := flag.String("api", ":8443", "API/WebUI address")
	dnsDomain := flag.String("domain", "", "DNS C2 domain")
	certFile := flag.String("cert", "server.crt", "TLS certificate")
	keyFile := flag.String("key", "server.key", "TLS private key")
	modulesDir := flag.String("modules", "./modules", "Modules directory")
	implantPath := flag.String("implant", "./implant.exe", "Implant binary for deploy task")
	dbPath := flag.String("db", "prism.db", "SQLite database path")
	addOperator := flag.String("add-operator", "", "Add operator in user:password format, then exit")
	pskHex := flag.String("psk", "", "Pre-shared key (hex) — must match the implant's embedded PSK from the builder")
	allowDefaultOp := flag.Bool("allow-default-operator", false,
		"INSECURE: auto-create operator:prism on first run if the operators table is empty. Never use in production.")
	printPSK := os.Getenv("PRISM_PRINT_PSK") == "1"
	flag.Parse()

	// Operator management mode
	if *addOperator != "" {
		parts := strings.SplitN(*addOperator, ":", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			fmt.Fprintln(os.Stderr, "[!] Format: --add-operator user:password")
			os.Exit(1)
		}
		if !isValidUsername(parts[0]) {
			fmt.Fprintln(os.Stderr, "[!] --add-operator username must be 1-32 printable ASCII characters (no '/', '\\', ':', ';' or whitespace)")
			os.Exit(1)
		}
		if len(parts[1]) < 8 {
			fmt.Fprintln(os.Stderr, "[!] --add-operator password must be at least 8 characters")
			os.Exit(1)
		}
		opStore, err := agents.NewStore(*dbPath)
		if err != nil {
			log.Fatalf("[!] Failed to open database: %v", err)
		}
		hash, _ := bcrypt.GenerateFromPassword([]byte(parts[1]), bcrypt.DefaultCost)
		opStore.DB().Exec(`CREATE TABLE IF NOT EXISTS operators (username TEXT PRIMARY KEY, password_hash TEXT)`)
		opStore.DB().Exec(`INSERT OR REPLACE INTO operators (username, password_hash) VALUES (?, ?)`, parts[0], string(hash))
		opStore.Close()
		fmt.Printf("[+] Operator %q added/updated\n", parts[0])
		os.Exit(0)
	}

	if *dnsDomain == "" {
		fmt.Fprintln(os.Stderr, "[!] --domain is required for DNS listener")
		flag.Usage()
		os.Exit(1)
	}

	var psk []byte
	var err error
	if *pskHex != "" {
		psk, err = hex.DecodeString(*pskHex)
		if err != nil || len(psk) != crypto.KeySize {
			log.Fatalf("[!] Invalid PSK: expected %d-byte hex string (run builder to get one): %v", crypto.KeySize, err)
		}
		if printPSK {
			log.Printf("[*] Using operator-provided PSK (PRISM_PRINT_PSK has no effect when --psk is supplied)")
		}
	} else {
		psk, err = crypto.GeneratePSK()
		if err != nil {
			log.Fatalf("[!] Failed to generate PSK: %v", err)
		}
		if printPSK {
			log.Printf("[*] Agent PSK (embed in implant): %x", psk)
		} else {
			log.Printf("[*] Generated new PSK (suppressed). Set PRISM_PRINT_PSK=1 to print, or pipe to: ./prism-build --psk $(...)")
		}
	}
	// Zeroize when main returns so a coredump or memory snapshot doesn't
	// reveal the key after shutdown.
	defer crypto.Zeroize(psk)

	// --https is kept as a CLI flag for backward compat with existing
	// operator workflows / scripts, but the implant transport was merged
	// into the API server so a single listener serves both. We just
	// log the value here and use --api for the actual bind.
	_ = httpsAddr

	store, err := agents.NewStore(*dbPath)
	if err != nil {
		log.Fatalf("[!] Failed to open database: %v", err)
	}
	defer store.Close()

	taskQueue := tasks.NewQueue()
	moduleStore := modules.NewStore(*modulesDir)

	cryptoCtx := &crypto.Context{PSK: psk}

	dnsListener := listeners.NewDNS(*dnsAddr, *dnsDomain, store, taskQueue, cryptoCtx)

	go func() {
		log.Printf("[*] DNS listener on %s (domain: %s)", *dnsAddr, *dnsDomain)
		if err := dnsListener.Start(); err != nil {
			log.Fatalf("[!] DNS listener: %v", err)
		}
	}()

	// One TLS listener serves the operator UI, the operator API, the
	// WebSocket, AND the implant's encrypted /api/v1/* beacons. The
	// implant routes are registered inside api.Server.
	apiServer := api.NewServer(*apiAddr, *certFile, *keyFile, *implantPath, store, taskQueue, moduleStore, cryptoCtx, *allowDefaultOp)
	log.Printf("[*] Web UI + implant transport on https://localhost%s", *apiAddr)
	log.Fatal(apiServer.Start())
}
