package doq

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewDevelopmentCertificate(t *testing.T) {
	certificate, err := NewDevelopmentCertificate()
	require.NoError(t, err)
	require.Len(t, certificate.Certificate, 1)
	require.NotNil(t, certificate.PrivateKey)

	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	require.NoError(t, err)
	assert.NoError(t, leaf.VerifyHostname("localhost"))
	assert.NoError(t, leaf.VerifyHostname("127.0.0.1"))
	assert.Contains(t, leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
}
