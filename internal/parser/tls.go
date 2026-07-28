package parser

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"time"

	"github.com/infracheck/infracheck/pkg/types"
)

func parseTLSCert(path string, result *Result) {
	td := parseCertFile(path)
	if td == nil {
		return
	}
	result.TLSData = append(result.TLSData, *td)
}

func parseCertFile(path string) *types.TLSData {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}

	now := time.Now()
	daysUntilExp := int(cert.NotAfter.Sub(now).Hours() / 24)
	if daysUntilExp < 0 {
		daysUntilExp = 0
	}

	selfSigned := cert.Issuer.String() == cert.Subject.String()
	isCA := cert.IsCA

	td := &types.TLSData{
		Path:         path,
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		NotBefore:    cert.NotBefore.Format(time.RFC3339),
		NotAfter:     cert.NotAfter.Format(time.RFC3339),
		DaysUntilExp: daysUntilExp,
		SelfSigned:   selfSigned,
		IsCA:         isCA,
	}

	return td
}

func checkTLSVersion(conn *tls.Conn) []string {
	versions := []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}
	currentVersion := conn.ConnectionState().Version
	if int(currentVersion) >= 0 && int(currentVersion) < len(versions) {
		return []string{versions[currentVersion]}
	}
	return nil
}

func findTLSCerts(dir string) []types.TLSData {
	var certs []types.TLSData
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if !entry.IsDir() && isCertFile(entry.Name()) {
			path := filepath.Join(dir, entry.Name())
			td := parseCertFile(path)
			if td != nil {
				certs = append(certs, *td)
			}
		}
	}
	return certs
}
