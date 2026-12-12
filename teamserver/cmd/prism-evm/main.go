package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
)

const (
	configMagic   uint32 = 0x4D535250
	configVersion uint16 = 2
	hostFieldLen         = 64
	plaintextSize        = 4 + 2 + 2 + 2 + 2 + hostFieldLen + hostFieldLen + 4 // 144
)

func main() {
	pskHex := flag.String("psk", "", "AES-256 PSK as 64-char hex (from builder)")
	host := flag.String("host", "", "C2 HTTPS domain (e.g. c2.example.com)")
	port := flag.Int("port", 443, "C2 HTTPS port")
	dnsDomain := flag.String("dns-domain", "", "C2 DNS domain (optional)")
	dnsPort := flag.Int("dns-port", 53, "C2 DNS port")
	chainID := flag.Uint64("chain-id", 0, "EVM chain id the implant will pin against. 0 disables the check (review #12).")
	flag.Parse()

	if *pskHex == "" || *host == "" {
		fmt.Fprintln(os.Stderr, "[!] --psk and --host are required")
		fmt.Fprintln(os.Stderr, "    Example: prism-evm --psk abcd1234... --host c2.example.com")
		os.Exit(1)
	}

	psk, err := hex.DecodeString(*pskHex)
	if err != nil || len(psk) != 32 {
		fmt.Fprintf(os.Stderr, "[!] Invalid PSK: expected 32-byte hex (64 chars), got %d bytes\n", len(psk))
		os.Exit(1)
	}

	if len(*host) >= hostFieldLen {
		fmt.Fprintf(os.Stderr, "[!] Host too long (max %d chars)\n", hostFieldLen-1)
		os.Exit(1)
	}

	if *port < 1 || *port > 65535 {
		fmt.Fprintf(os.Stderr, "[!] --port out of range: %d\n", *port)
		os.Exit(1)
	}
	if *dnsPort < 1 || *dnsPort > 65535 {
		fmt.Fprintf(os.Stderr, "[!] --dns-port out of range: %d\n", *dnsPort)
		os.Exit(1)
	}

	pt := make([]byte, plaintextSize)
	binary.LittleEndian.PutUint32(pt[0:4], configMagic)
	binary.LittleEndian.PutUint16(pt[4:6], configVersion)

	var flags uint16
	if *dnsDomain != "" {
		flags |= 1
	}
	binary.LittleEndian.PutUint16(pt[6:8], flags)
	binary.LittleEndian.PutUint16(pt[8:10], uint16(*port))
	binary.LittleEndian.PutUint16(pt[10:12], uint16(*dnsPort))
	copy(pt[12:76], []byte(*host))
	if *dnsDomain != "" {
		copy(pt[76:140], []byte(*dnsDomain))
	}
	// chain_id (uint32 LE) at offset 140 — bounds-checked.
	chain32 := uint32(*chainID)
	if *chainID > 0xFFFFFFFF {
		fmt.Fprintf(os.Stderr, "[!] --chain-id overflows uint32: %d\n", *chainID)
		os.Exit(1)
	}
	binary.LittleEndian.PutUint32(pt[140:144], chain32)

	// Encrypt with AES-GCM, not CBC. The on-chain blob is publicly readable,
	// so integrity matters as much as confidentiality: GCM's auth tag stops an
	// attacker from bit-flipping the ciphertext to redirect the implant to a
	// host/port of their choosing. Layout matches the implant's
	// crypto_aes_decrypt: nonce(12) || ciphertext || tag(16).
	block, err := aes.NewCipher(psk)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] AES init failed: %v\n", err)
		os.Exit(1)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] GCM init failed: %v\n", err)
		os.Exit(1)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		fmt.Fprintf(os.Stderr, "[!] RNG failed: %v\n", err)
		os.Exit(1)
	}
	blob := gcm.Seal(nonce, nonce, pt, nil)

	fmt.Printf("[*] Prism EVM Config Encryptor\n")
	fmt.Printf("    Host:       %s:%d\n", *host, *port)
	if *dnsDomain != "" {
		fmt.Printf("    DNS Domain: %s:%d\n", *dnsDomain, *dnsPort)
	}
	fmt.Printf("    Plaintext:  %d bytes\n", len(pt))
	fmt.Printf("    Encrypted:  %d bytes (nonce + ciphertext + tag, AES-GCM)\n", len(blob))
	fmt.Printf("\n[+] Encrypted config blob:\n0x%s\n", hex.EncodeToString(blob))

	fmt.Printf("\n[*] Deploy with forge:\n")
	fmt.Printf("    forge create contracts/PrismC2.sol:PrismC2 \\\n")
	fmt.Printf("      --constructor-args 0x%s \\\n", hex.EncodeToString(blob))
	fmt.Printf("      --rpc-url <RPC_URL> --private-key <KEY>\n")

	fmt.Printf("\n[*] Rotate config (update existing contract):\n")
	fmt.Printf("    cast send <CONTRACT_ADDR> \\\n")
	fmt.Printf("      \"updateConfig(bytes)\" 0x%s \\\n", hex.EncodeToString(blob))
	fmt.Printf("      --rpc-url <RPC_URL> --private-key <KEY>\n")

	fmt.Printf("\n[*] Verify on-chain:\n")
	fmt.Printf("    cast call <CONTRACT_ADDR> \"getConfig()\" --rpc-url <RPC_URL>\n")

	fmt.Printf("\n[*] Implant builder flags:\n")
	fmt.Printf("    --contract <CONTRACT_ADDR> --rpc-host <RPC_HOST> --rpc-port <RPC_PORT>\n")
}
