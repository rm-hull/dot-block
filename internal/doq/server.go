package doq

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const (
	alpn             = "doq"
	protocolError    = quic.StreamErrorCode(0x2)
	minMessageLength = 12
	maxMessageLength = 1<<16 - 1
)

type Server struct {
	listener *quic.Listener
	handler  dns.Handler
}

func NewServer(address string, tlsConfig *tls.Config, handler dns.Handler) (*Server, error) {
	if tlsConfig == nil {
		return nil, errors.New("DoQ requires a TLS configuration")
	}
	if handler == nil {
		return nil, errors.New("DoQ requires a DNS handler")
	}

	config := tlsConfig.Clone()
	if config.MinVersion < tls.VersionTLS13 {
		config.MinVersion = tls.VersionTLS13
	}
	config.NextProtos = []string{alpn}

	listener, err := quic.ListenAddr(address, config, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to start DoQ listener")
	}

	return &Server{listener: listener, handler: handler}, nil
}

func (s *Server) Addr() net.Addr {
	return s.listener.Addr()
}

func (s *Server) Close() error {
	return s.listener.Close()
}

func (s *Server) Serve(ctx context.Context) error {
	var connections sync.WaitGroup
	defer connections.Wait()

	for {
		conn, err := s.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.Wrap(err, "failed to accept DoQ connection")
		}

		connections.Add(1)
		go func() {
			defer connections.Done()
			s.serveConnection(ctx, conn)
		}()
	}
}

func (s *Server) serveConnection(ctx context.Context, conn *quic.Conn) {
	stopOnShutdown := context.AfterFunc(ctx, func() {
		_ = conn.CloseWithError(0, "server shutting down")
	})
	defer stopOnShutdown()
	defer func() { _ = conn.CloseWithError(0, "") }()

	var streams sync.WaitGroup
	defer streams.Wait()

	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}

		streams.Add(1)
		go func() {
			defer streams.Done()
			s.serveStream(stream, conn)
		}()
	}
}

func (s *Server) serveStream(stream *quic.Stream, conn *quic.Conn) {
	defer func() { _ = stream.Close() }()

	var prefix [2]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		resetStream(stream)
		return
	}
	messageLength := int(binary.BigEndian.Uint16(prefix[:]))
	if messageLength < minMessageLength {
		resetStream(stream)
		return
	}

	message := make([]byte, messageLength)
	if _, err := io.ReadFull(stream, message); err != nil {
		resetStream(stream)
		return
	}
	var trailingData [1]byte
	if n, err := stream.Read(trailingData[:]); n != 0 || err != io.EOF {
		resetStream(stream)
		return
	}

	request := new(dns.Msg)
	if err := request.Unpack(message); err != nil || request.Id != 0 || request.Response {
		resetStream(stream)
		return
	}

	writer := &responseWriter{
		stream:     stream,
		localAddr:  conn.LocalAddr(),
		remoteAddr: conn.RemoteAddr(),
	}
	s.handler.ServeDNS(writer, request)
}

func resetStream(stream *quic.Stream) {
	stream.CancelRead(protocolError)
	stream.CancelWrite(protocolError)
}

type responseWriter struct {
	stream     *quic.Stream
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (w *responseWriter) LocalAddr() net.Addr  { return w.localAddr }
func (w *responseWriter) RemoteAddr() net.Addr { return w.remoteAddr }
func (w *responseWriter) TsigStatus() error    { return nil }
func (w *responseWriter) TsigTimersOnly(bool)  {}
func (w *responseWriter) Hijack()              {}

func (w *responseWriter) WriteMsg(message *dns.Msg) error {
	response := message.Copy()
	response.Id = 0
	packed, err := response.Pack()
	if err != nil {
		return err
	}
	_, err = w.writeMessage(packed)
	return err
}

func (w *responseWriter) Write(message []byte) (int, error) {
	response := new(dns.Msg)
	if err := response.Unpack(message); err != nil {
		return 0, err
	}
	response.Id = 0
	packed, err := response.Pack()
	if err != nil {
		return 0, err
	}
	if _, err := w.writeMessage(packed); err != nil {
		return 0, err
	}
	return len(message), nil
}

func (w *responseWriter) writeMessage(message []byte) (int, error) {
	if len(message) < minMessageLength || len(message) > maxMessageLength {
		return 0, errors.New("invalid DoQ DNS message length")
	}

	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(message)))
	if err := writeAll(w.stream, prefix[:]); err != nil {
		return 0, err
	}
	if err := writeAll(w.stream, message); err != nil {
		return 0, err
	}
	return len(message), nil
}

func (w *responseWriter) Close() error {
	return w.stream.Close()
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
