// prism-tlsgen — generate a self-signed cert + matching key + the
// 32-byte PSK for the teamserver. Prints the leaf SHA-256 (cert pin)
// the implant should pin against, and the PSK hex the builder embeds.
//
// Why this exists: the implant's cert-pin check (CFG_CERT_PIN) defeats the
// on-path attacker who otherwise terminates TLS and reads the AES-GCM
// session. The operator has to:
//   1. Generate (or obtain) a cert + PSK.
//   2. Hash the leaf to SHA-256.
//   3. Pass --tls-cert <path> to the builder, --psk-file <psk.hex>.
//
// Steps 1 + 2 are easy to misdo (wrong cert in the chain, DER vs PEM,
// stripping the BEGIN/END markers, hashing the wrong thing, mistyping
// the 64-hex PSK). One tool, one command, one printed pin + PSK is
// harder to get wrong than a copy-paste of an openssl pipeline.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	commonName := flag.String("cn", "prism", "Common Name for the cert (typically the C2 domain)")
	sans := flag.String("sans", "", "Comma-separated SubjectAltNames (DNS / IP). Defaults to CN + 127.0.0.1 + ::1.")
	days := flag.Int("days", 365, "Validity in days")
	outDir := flag.String("out", ".", "Output directory for server.crt and server.key")
	keyType := flag.String("key", "ecdsa", "ecdsa (P-256) or rsa (4096-bit). ECDSA is faster + smaller; RSA is the historical default.")
	noCmd := flag.Bool("no-print-cmd", false, "Suppress the prism-build invocation line in the output")
	flag.Parse()

	if *days < 1 || *days > 3650 {
		fmt.Fprintln(os.Stderr, "[!] --days must be between 1 and 3650")
		os.Exit(1)
	}

	// Build the SAN list. Always include CN + loopback so the implant can
	// beacon against the teamserver during local testing.
	sanList := []string{*commonName, "127.0.0.1", "::1"}
	if *sans != "" {
		for _, s := range strings.Split(*sans, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				sanList = append(sanList, s)
			}
		}
	}

	// Generate the key.
	var (
		priv       any
		sigAlg     x509.SignatureAlgorithm
		pubKey     any
		keyPEMType string
	)
	switch strings.ToLower(*keyType) {
	case "ecdsa", "ec":
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			fail("EC keygen: %v", err)
		}
		priv = ec
		sigAlg = x509.ECDSAWithSHA256
		pubKey = &ec.PublicKey
		keyPEMType = "EC"
	case "rsa":
		rsaKey, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			fail("RSA keygen: %v", err)
		}
		priv = rsaKey
		sigAlg = x509.SHA256WithRSA
		pubKey = &rsaKey.PublicKey
		keyPEMType = "RSA"
	default:
		fail("--key must be 'ecdsa' or 'rsa'")
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		fail("serial: %v", err)
	}

	// Build the certificate template. The signature algorithm has to match
	// the key type before CreateCertificate.
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   *commonName,
			Organization: []string{"Prism"},
		},
		NotBefore:             time.Now().Add(-time.Hour), // skew tolerance
		NotAfter:              time.Now().Add(time.Duration(*days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SignatureAlgorithm:    sigAlg,
		// Self-signed: subject == issuer.
	}
	// SubjectAltName: mix DNS and IP entries based on parseability.
	for _, s := range sanList {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubKey, priv)
	if err != nil {
		fail("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		fail("parse cert: %v", err)
	}

	certPath := filepath.Join(*outDir, "server.crt")
	keyPath := filepath.Join(*outDir, "server.key")
	pskPath := filepath.Join(*outDir, "psk.hex")
	if err := os.MkdirAll(*outDir, 0750); err != nil {
		fail("mkdir %s: %v", *outDir, err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	}), 0644); err != nil {
		fail("write cert: %v", err)
	}
	// Encode the private key in PKCS#8 so the same key blob works for
	// ECDSA and RSA, and so the operator doesn't need to know which
	// underlying type it is.
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fail("marshal key: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	}), 0600); err != nil {
		fail("write key: %v", err)
	}

	// Generate the 32-byte AES-256 PSK the implant and teamserver share.
	// Written as lowercase hex + newline (the format prism-server reads
	// via --psk-file and the builder via --psk-file).
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		fail("psk: %v", err)
	}
	pskHexStr := hex.EncodeToString(psk)
	if err := os.WriteFile(pskPath, []byte(pskHexStr+"\n"), 0600); err != nil {
		fail("write psk: %v", err)
	}

	pin := sha256.Sum256(derBytes)

	fmt.Printf("[+] Prism TLS + PSK generator\n")
	fmt.Printf("    CN:         %s\n", *commonName)
	fmt.Printf("    SANs:       %s\n", strings.Join(sanList, ", "))
	fmt.Printf("    Validity:   %d days (%s → %s)\n",
		*days,
		leaf.NotBefore.Format("2006-01-02"),
		leaf.NotAfter.Format("2006-01-02"),
	)
	fmt.Printf("    Key type:   %s\n", keyPEMType)
	fmt.Printf("    Cert:       %s\n", certPath)
	fmt.Printf("    Key:        %s (mode 0600)\n", keyPath)
	fmt.Printf("    PSK file:   %s (mode 0600)\n", pskPath)
	fmt.Printf("    PSK hex:    %s\n", pskHexStr)
	fmt.Printf("    Cert pin:   %s\n", hex.EncodeToString(pin[:]))
	fmt.Printf("    Issuer:     self-signed (CN=%s)\n", leaf.Issuer.CommonName)
	fmt.Printf("    Serial:     %s\n", leaf.SerialNumber.String())

	if !*noCmd {
		fmt.Println()
		fmt.Println("[*] Use these files with the teamserver:")
		fmt.Printf("    prism-server.exe --cert %s --key %s --psk-file %s ...\n", certPath, keyPath, pskPath)
		fmt.Println()
		fmt.Println("[*] And embed the pin + PSK in the implant via the builder:")
		fmt.Printf("    prism-build.exe --rust --tls-cert %s --psk-file %s --host c2.example.com ...\n", certPath, pskPath)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[!] "+format+"\n", args...)
	os.Exit(1)
}
