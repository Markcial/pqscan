package scan

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	sshBanner           = "SSH-2.0-pqscan"
	sshMsgKexInit       = 20
	kexInitSource       = "ssh_msg_kexinit"
	kexSntrup           = "sntrup761x25519-sha512"
	kexSntrupLibSSH     = "sntrup761x25519-sha512@openssh.com"
	kexMLKEM            = "mlkem768x25519-sha256"
	advertisedSntrup    = "advertised"
	hostKeyMLDSA        = "ssh-mldsa44-ed25519"
	hostKeyMLDSAExp     = "ssh-mldsa44-ed25519@openssh.com"
	pqHostKeyAdvertised = "advertised"
	pqHostKeyNegotiated = "negotiated"
)

// readAdvertisement exchanges SSH version strings and reads the server's
// SSH_MSG_KEXINIT. It does not perform a key exchange. The name lists are
// what the server advertised, not what was negotiated.
func readAdvertisement(conn net.Conn) (*SSHAdvertisement, string, error) {
	adv := &SSHAdvertisement{Source: kexInitSource}
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, sshBanner+"\r\n"); err != nil {
		return adv, "", err
	}
	version, err := readSSHVersion(br)
	if err != nil {
		return adv, "", err
	}
	if err := writeSSHPacket(conn, clientKexInit()); err != nil {
		return adv, version, err
	}
	payload, err := readSSHPacket(br)
	if err != nil {
		return adv, version, err
	}
	if len(payload) == 0 || payload[0] != sshMsgKexInit {
		return adv, version, fmt.Errorf("ssh: expected SSH_MSG_KEXINIT, got %d", firstByte(payload))
	}
	kex, hostKeys, err := parseKexInit(payload)
	if err != nil {
		return adv, version, err
	}
	adv.Kex = kex
	adv.HostKeys = hostKeys
	adv.Sntrup = containsSntrup(kex)
	adv.MLDSA44Ed25519 = containsName(hostKeys, hostKeyMLDSA)
	adv.MLDSA44Ed25519Experimental = containsName(hostKeys, hostKeyMLDSAExp)
	return adv, version, nil
}

func firstByte(b []byte) int {
	if len(b) == 0 {
		return -1
	}
	return int(b[0])
}

func readSSHVersion(r *bufio.Reader) (string, error) {
	for i := 0; i < 10; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if len(line) > 255 {
			return "", errors.New("ssh: version line is too long")
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
	}
	return "", errors.New("ssh: no version string")
}

func clientKexInit() []byte {
	buf := []byte{sshMsgKexInit}
	cookie := make([]byte, 16)
	_, _ = rand.Read(cookie)
	buf = append(buf, cookie...)
	buf = appendNameList(buf, []string{kexMLKEM, "curve25519-sha256"})
	buf = appendNameList(buf, []string{"ssh-ed25519"})
	buf = appendNameList(buf, []string{"aes128-gcm@openssh.com"})
	buf = appendNameList(buf, []string{"aes128-gcm@openssh.com"})
	buf = appendNameList(buf, []string{"hmac-sha2-256"})
	buf = appendNameList(buf, []string{"hmac-sha2-256"})
	buf = appendNameList(buf, []string{"none"})
	buf = appendNameList(buf, []string{"none"})
	buf = appendNameList(buf, nil)
	buf = appendNameList(buf, nil)
	buf = append(buf, 0)          // first_kex_packet_follows
	buf = append(buf, 0, 0, 0, 0) // reserved
	return buf
}

func parseKexInit(payload []byte) (kex, hostKeys []string, err error) {
	// msg byte + 16 byte cookie
	if len(payload) < 17 {
		return nil, nil, errors.New("ssh: short SSH_MSG_KEXINIT")
	}
	rest := payload[17:]
	kex, rest, err = takeNameList(rest)
	if err != nil {
		return nil, nil, err
	}
	hostKeys, _, err = takeNameList(rest)
	if err != nil {
		return nil, nil, err
	}
	return kex, hostKeys, nil
}

func appendNameList(dst []byte, names []string) []byte {
	s := strings.Join(names, ",")
	var lenb [4]byte
	binary.BigEndian.PutUint32(lenb[:], uint32(len(s)))
	dst = append(dst, lenb[:]...)
	return append(dst, s...)
}

func takeNameList(b []byte) ([]string, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("ssh: short name-list")
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || n > len(b)-4 {
		return nil, nil, errors.New("ssh: name-list overflows packet")
	}
	s := string(b[4 : 4+n])
	rest := b[4+n:]
	if s == "" {
		return nil, rest, nil
	}
	return strings.Split(s, ","), rest, nil
}

func writeSSHPacket(w io.Writer, payload []byte) error {
	// Packet length || padding length || payload || padding is a multiple of 8.
	// Padding is at least 4 bytes. RFC 4253 section 6.
	pad := 8 - ((5 + len(payload)) % 8)
	if pad < 4 {
		pad += 8
	}
	packetLen := 1 + len(payload) + pad
	buf := make([]byte, 4+packetLen)
	binary.BigEndian.PutUint32(buf[:4], uint32(packetLen))
	buf[4] = byte(pad)
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func readSSHPacket(r io.Reader) ([]byte, error) {
	var lenb [4]byte
	if _, err := io.ReadFull(r, lenb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenb[:])
	if n < 5 || n > 256*1024 {
		return nil, fmt.Errorf("ssh: bad packet length %d", n)
	}
	rest := make([]byte, n)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	pad := int(rest[0])
	if pad < 4 || 1+pad > len(rest) {
		return nil, errors.New("ssh: bad padding")
	}
	return rest[1 : len(rest)-pad], nil
}

func containsName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

func containsSntrup(names []string) bool {
	for _, n := range names {
		if isSntrup(n) {
			return true
		}
	}
	return false
}

func isSntrup(name string) bool {
	return name == kexSntrup || name == kexSntrupLibSSH || strings.HasPrefix(name, "sntrup761x25519")
}

func dialContext(ctx context.Context, addr string, opt Options) (net.Conn, error) {
	if opt.DialContext != nil {
		return opt.DialContext(ctx, "tcp", addr)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}

func dialTimeout(ctx context.Context, addr string, opt Options) (net.Conn, error) {
	dctx := ctx
	if opt.Timeout > 0 {
		var cancel context.CancelFunc
		dctx, cancel = context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
	}
	conn, err := dialContext(dctx, addr, opt)
	if err != nil {
		return nil, err
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	return conn, nil
}
