package doq

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServerServesDNSMessagesOverQUIC(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer certificateServer.Close()

	certificate := certificateServer.TLS.Certificates[0]
	if certificate.Leaf == nil {
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		require.NoError(t, err)
		certificate.Leaf = leaf
	}
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(certificate.Leaf)

	server, err := NewServer("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}}, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		assert.Zero(t, req.Id)
		response := new(dns.Msg)
		response.SetReply(req)
		response.Authoritative = true
		require.NoError(t, w.WriteMsg(response))
	}))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(ctx)
	}()

	client, err := quic.DialAddr(ctx, server.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"doq"},
		RootCAs:    rootCAs,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = client.CloseWithError(0, "test complete") }()

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	query.Id = 0
	message, err := query.Pack()
	require.NoError(t, err)

	stream, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	prefix := make([]byte, 2)
	binary.BigEndian.PutUint16(prefix, uint16(len(message)))
	_, err = stream.Write(append(prefix, message...))
	require.NoError(t, err)
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	_, err = stream.Read(prefix)
	require.Error(t, err, "server must wait for the client to finish its request stream")
	require.NoError(t, stream.Close())

	require.NoError(t, stream.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = io.ReadFull(stream, prefix)
	require.NoError(t, err)
	responseLength := int(binary.BigEndian.Uint16(prefix))
	responseWire := make([]byte, responseLength)
	_, err = io.ReadFull(stream, responseWire)
	require.NoError(t, err)

	response := new(dns.Msg)
	require.NoError(t, response.Unpack(responseWire))
	assert.Zero(t, response.Id)
	assert.True(t, response.Response)
	assert.Equal(t, dns.RcodeSuccess, response.Rcode)
	assert.Equal(t, query.Question, response.Question)

	cancel()
	require.NoError(t, server.Close())
	select {
	case err := <-serveDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("DoQ server did not stop")
	}
}
