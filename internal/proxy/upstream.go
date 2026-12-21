package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// DialTunnel opens a raw TCP connection to addr for a pass-through CONNECT
// tunnel or a raw send, honouring the configured upstream proxy.
func (p *Proxy) DialTunnel(ctx context.Context, addr string) (net.Conn, error) {
	o := p.opts.Load()
	if o == nil || o.upstream == nil {
		return p.dial(ctx, "tcp", addr)
	}
	return dialVia(ctx, p.dial, o.upstream, addr)
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// setHandshakeDeadline bounds a proxy handshake on conn.
func setHandshakeDeadline(ctx context.Context, conn net.Conn) {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(15 * time.Second)
	}
	_ = conn.SetDeadline(dl)
}

// dialVia reaches addr through an http(s) or socks5 proxy.
func dialVia(ctx context.Context, dial dialFunc, proxy *url.URL, addr string) (net.Conn, error) {
	switch proxy.Scheme {
	case "socks5", "socks5h":
		conn, err := dial(ctx, "tcp", hostPortDefault(proxy, "1080"))
		if err != nil {
			return nil, err
		}
		user, pass := "", ""
		if proxy.User != nil {
			user = proxy.User.Username()
			pass, _ = proxy.User.Password()
		}
		setHandshakeDeadline(ctx, conn)
		if err := socks5Handshake(conn, addr, user, pass); err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks5 %s: %w", proxy.Host, err)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	case "http", "https":
		port := "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
		conn, err := dial(ctx, "tcp", hostPortDefault(proxy, port))
		if err != nil {
			return nil, err
		}
		setHandshakeDeadline(ctx, conn)
		if proxy.Scheme == "https" {
			tc := tls.Client(conn, &tls.Config{ServerName: proxy.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			conn = tc
		}
		req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
		if proxy.User != nil {
			pass, _ := proxy.User.Password()
			req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+pass)) + "\r\n"
		}
		req += "\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("upstream proxy refused CONNECT: %s", resp.Status)
		}
		_ = conn.SetDeadline(time.Time{})
		return &readBufferedConn{Conn: conn, br: br}, nil
	}
	return nil, fmt.Errorf("unsupported upstream proxy scheme %q", proxy.Scheme)
}

func hostPortDefault(u *url.URL, port string) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// socks5Handshake performs an RFC 1928 CONNECT (with RFC 1929 username and
// password authentication when user is set). The target host name is sent
// to the proxy unresolved.
func socks5Handshake(conn net.Conn, addr, user, pass string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("bad port %q", portStr)
	}
	methods := []byte{0x00}
	if user != "" {
		methods = []byte{0x00, 0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 0x05 {
		return errors.New("not a SOCKS5 server")
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if user == "" || len(user) > 255 || len(pass) > 255 {
			return errors.New("proxy requires username/password")
		}
		auth := append([]byte{0x01, byte(len(user))}, user...)
		auth = append(append(auth, byte(len(pass))), pass...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[1] != 0x00 {
			return errors.New("authentication failed")
		}
	default:
		return errors.New("no acceptable authentication method")
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(append(req, 0x01), ip4...)
		} else {
			req = append(append(req, 0x04), ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("host name too long")
		}
		req = append(append(req, 0x03, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("connect failed (reply code %d)", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		skip = int(l[0])
	default:
		return errors.New("bad address type in reply")
	}
	_, err = io.ReadFull(conn, make([]byte, skip+2))
	return err
}
