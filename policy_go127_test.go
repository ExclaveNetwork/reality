// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !go1.28

package reality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

func setPolicy(t *testing.T, kex, auth string) {
	t.Helper()
	for _, v := range []string{kex, auth} {
		if v != "all" && v != "no256ecc" && v != "pq" {
			t.Fatalf("unknown policy %q", v)
		}
	}
	oldKex, oldAuth := kexPolicyValue, authPolicyValue
	kexPolicyValue, authPolicyValue = kex, auth
	t.Cleanup(func() { kexPolicyValue, authPolicyValue = oldKex, oldAuth })
}

func TestPolicyCurves(t *testing.T) {
	all := []CurveID{X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024,
		CurveP384, CurveP521, X25519, CurveP256}
	tests := []struct {
		kex, auth string
		version   uint16
		want      []CurveID
	}{
		{"all", "all", VersionTLS13, all},
		{"no256ecc", "all", VersionTLS13, []CurveID{X25519MLKEM768, SecP256r1MLKEM768,
			SecP384r1MLKEM1024, MLKEM1024, CurveP384, CurveP521}},
		{"no256ecc", "all", VersionTLS12, []CurveID{CurveP384, CurveP521}},
		{"pq", "all", VersionTLS13, []CurveID{X25519MLKEM768, SecP256r1MLKEM768,
			SecP384r1MLKEM1024, MLKEM1024}},
		{"pq", "all", VersionTLS12, []CurveID{}},
		// tlsauth does not affect key exchanges.
		{"all", "pq", VersionTLS13, all},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("tlskex=%s/tlsauth=%s/%s", test.kex, test.auth, VersionName(test.version)), func(t *testing.T) {
			setPolicy(t, test.kex, test.auth)
			want := slices.Clone(test.want)
			// The policy is a filter, so it applies to CurvePreferences, too.
			config := &Config{CurvePreferences: all}
			if got := config.curvePreferences(test.version); !slices.Equal(got, want) {
				t.Errorf("got curves %v, want %v", got, want)
			}
		})
	}
}

func TestPolicySignatureAlgorithms(t *testing.T) {
	mldsa := []SignatureScheme{MLDSA44, MLDSA65, MLDSA87}
	tls13 := []SignatureScheme{MLDSA44, MLDSA65, MLDSA87, PSSWithSHA256, ECDSAWithP256AndSHA256,
		Ed25519, PSSWithSHA384, PSSWithSHA512, ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512}
	tls12 := []SignatureScheme{PSSWithSHA256, ECDSAWithP256AndSHA256, Ed25519, PSSWithSHA384,
		PSSWithSHA512, PKCS1WithSHA256, PKCS1WithSHA384, PKCS1WithSHA512,
		ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512}
	tests := []struct {
		kex, auth string
		version   uint16
		want      []SignatureScheme
	}{
		{"all", "all", VersionTLS13, tls13},
		{"all", "all", VersionTLS12, tls12},
		{"all", "no256ecc", VersionTLS13, []SignatureScheme{MLDSA44, MLDSA65, MLDSA87, PSSWithSHA256,
			PSSWithSHA384, PSSWithSHA512, ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512}},
		// Before TLS 1.3, ECDSAWithP256AndSHA256 is not tied to P-256.
		{"all", "no256ecc", VersionTLS12, []SignatureScheme{PSSWithSHA256, ECDSAWithP256AndSHA256,
			PSSWithSHA384, PSSWithSHA512, PKCS1WithSHA256, PKCS1WithSHA384, PKCS1WithSHA512,
			ECDSAWithP384AndSHA384, ECDSAWithP521AndSHA512}},
		{"all", "pq", VersionTLS13, mldsa},
		{"all", "pq", VersionTLS12, []SignatureScheme{}},
		// tlskex does not affect authentication.
		{"pq", "all", VersionTLS13, tls13},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("tlskex=%s/tlsauth=%s/%s", test.kex, test.auth, VersionName(test.version)), func(t *testing.T) {
			setPolicy(t, test.kex, test.auth)
			if got := supportedSignatureAlgorithms(test.version, test.version); !slices.Equal(got, test.want) {
				t.Errorf("got signature algorithms %v, want %v", got, test.want)
			}
		})
	}

	// A P-384 key can sign with ECDSAWithP256AndSHA256 in TLS 1.2.
	setPolicy(t, "all", "no256ecc")
	sigAlgs := []SignatureScheme{ECDSAWithP256AndSHA256}
	if got, err := selectSignatureScheme(VersionTLS12, &testECDSAP384Cert, sigAlgs); err != nil || got != ECDSAWithP256AndSHA256 {
		t.Errorf("selected %v, %v for a P-384 key in TLS 1.2, want ECDSAWithP256AndSHA256", got, err)
	}
}

func TestPolicyHandshake(t *testing.T) {
	tests := []struct {
		name       string
		kex, auth  string
		cert       Certificate
		maxVersion uint16
		wantErr    string
	}{
		{"no256ecc/RSA/TLSv12", "no256ecc", "no256ecc", testRSA2048Cert, VersionTLS12, ""},
		{"no256ecc/P384/TLSv12", "no256ecc", "no256ecc", testECDSAP384Cert, VersionTLS12, ""},
		{"no256ecc/P384/TLSv13", "no256ecc", "no256ecc", testECDSAP384Cert, VersionTLS13, ""},
		// Before TLS 1.2 the server's key is checked in generateServerKeyExchange.
		{"no256ecc/P256/TLSv11", "all", "no256ecc", testECDSAP256Cert, VersionTLS11, "server: tls: certificate is not allowed"},
		{"no256ecc/P256/TLSv12", "all", "no256ecc", testECDSAP256Cert, VersionTLS12, "tlsauth=no256ecc"},
		{"no256ecc/P256/TLSv13", "all", "no256ecc", testECDSAP256Cert, VersionTLS13, "tlsauth=no256ecc"},
		{"no256ecc/Ed25519/TLSv13", "all", "no256ecc", testEd25519Cert, VersionTLS13, "tlsauth=no256ecc"},
		{"kexpq/TLSv13", "pq", "all", testECDSAP256Cert, VersionTLS13, ""},
		{"pq/MLDSA/TLSv13", "pq", "pq", testMLDSA65Cert, VersionTLS13, ""},
		{"pq/RSA/TLSv13", "all", "pq", testRSA2048Cert, VersionTLS13, "tlsauth=pq"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setPolicy(t, test.kex, test.auth)
			serverConfig := &Config{Certificates: []Certificate{test.cert}, Time: testTime,
				MinVersion: VersionTLS10}
			clientConfig := &Config{InsecureSkipVerify: true, ServerName: "servername",
				MinVersion: VersionTLS10, MaxVersion: test.maxVersion, Time: testTime}
			ss, cs, err := testHandshake(t, clientConfig, serverConfig)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Errorf("got error %v, want it to contain %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if ss.Version != test.maxVersion || cs.Version != test.maxVersion {
				t.Errorf("got versions %#x and %#x, want %#x", ss.Version, cs.Version, test.maxVersion)
			}
			if !kexPolicyAllowsCurve(ss.CurveID) || ss.CurveID != cs.CurveID {
				t.Errorf("got curves %v and %v", ss.CurveID, cs.CurveID)
			}
		})
	}
}

func TestPolicyKEXCertificateCurve(t *testing.T) {
	setPolicy(t, "no256ecc", "all")
	// The peer offers P-256 for the certificate and P-384 for ECDHE.
	chi := &ClientHelloInfo{
		SupportedVersions: []uint16{VersionTLS12},
		SupportedCurves:   []CurveID{CurveP256, CurveP384},
		SupportedPoints:   []uint8{pointFormatUncompressed},
		CipherSuites:      []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes:  []SignatureScheme{ECDSAWithP256AndSHA256},
	}
	if err := chi.SupportsCertificate(&testECDSAP256Cert); err != nil {
		t.Fatalf("P-256 signing key with P-384 key exchange: %v", err)
	}
	chi.SupportedCurves = []CurveID{CurveP384}
	if err := chi.SupportsCertificate(&testECDSAP256Cert); err == nil {
		t.Error("accepted certificate on a curve the client did not offer")
	}
}

func TestPolicyClientHelloSignatureAlgorithms(t *testing.T) {
	setPolicy(t, "all", "no256ecc")
	for _, maxVersion := range []uint16{VersionTLS12, VersionTLS13} {
		c := Client(nil, &Config{ServerName: "example.com", MinVersion: VersionTLS12, MaxVersion: maxVersion})
		hello, _, _, err := c.makeClientHello()
		if err != nil {
			t.Fatal(err)
		}
		for _, algorithms := range [][]SignatureScheme{hello.supportedSignatureAlgorithms, hello.supportedSignatureAlgorithmsCert} {
			if got, want := slices.Contains(algorithms, ECDSAWithP256AndSHA256), maxVersion == VersionTLS12; got != want {
				t.Errorf("max %s: got %v, want ECDSA/SHA-256 present = %t", VersionName(maxVersion), algorithms, want)
			}
		}
	}
}

func TestPolicyCertificateSelection(t *testing.T) {
	// The server skips the certificates it is not allowed to use, even if the
	// client doesn't send signature_algorithms, like before TLS 1.2.
	for _, version := range []uint16{VersionTLS10, VersionTLS11, VersionTLS12, VersionTLS13} {
		t.Run(VersionName(version), func(t *testing.T) {
			setPolicy(t, "all", "no256ecc")
			serverConfig := &Config{Certificates: []Certificate{testECDSAP256Cert, testECDSAP384Cert},
				Time: testTime, MinVersion: VersionTLS10}
			clientConfig := &Config{InsecureSkipVerify: true, MinVersion: VersionTLS10,
				MaxVersion: version, Time: testTime}
			_, cs, err := testHandshake(t, clientConfig, serverConfig)
			if err != nil {
				t.Fatal(err)
			}
			if got := cs.PeerCertificates[0]; !got.Equal(testECDSAP384Cert.Leaf) {
				t.Errorf("server selected the certificate of %v, want the P-384 one", got.Subject)
			}
		})
	}
}

func TestPolicyLegacyClientCertificate(t *testing.T) {
	setPolicy(t, "all", "no256ecc")
	c, s := localPipe(t)
	defer c.Close()
	defer s.Close()
	serverConfig := &Config{Certificates: []Certificate{testRSA2048Cert}, Time: testTime,
		MinVersion: VersionTLS10, ClientAuth: RequireAnyClientCert}
	clientConfig := &Config{InsecureSkipVerify: true, Time: testTime,
		MinVersion: VersionTLS10, MaxVersion: VersionTLS11,
		GetClientCertificate: func(*CertificateRequestInfo) (*Certificate, error) {
			return &testECDSAP256Cert, nil
		}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Server(s, serverConfig).Handshake()
	}()
	err := Client(c, clientConfig).Handshake()
	c.Close()
	<-done // the server reads the policy
	if want := "tls: certificate is not allowed by GODEBUG setting tlsauth=no256ecc"; err == nil || err.Error() != want {
		t.Errorf("got error %v, want %q", err, want)
	}
}

func TestPolicyPeerLeaf(t *testing.T) {
	setPolicy(t, "all", "no256ecc")
	newConn := func(t *testing.T, client bool, config *Config) *Conn {
		c, s := localPipe(t)
		t.Cleanup(func() { c.Close(); s.Close() })
		go io.Copy(io.Discard, s) // alerts
		conn := Server(c, config)
		if client {
			conn = Client(c, config)
		}
		conn.vers = VersionTLS13
		return conn
	}
	check := func(side string, p256Err, p384Err error) {
		want := side + "'s certificate is not allowed by GODEBUG setting tlsauth=no256ecc"
		if p256Err == nil || !strings.Contains(p256Err.Error(), want) {
			t.Errorf("got error %v, want %q", p256Err, want)
		}
		if p384Err != nil {
			t.Errorf("%s's P-384 certificate rejected: %v", side, p384Err)
		}
	}
	config := &Config{InsecureSkipVerify: true, ClientAuth: RequireAnyClientCert}
	check("server", newConn(t, true, config).verifyServerCertificate(testECDSAP256Cert.Certificate),
		newConn(t, true, config).verifyServerCertificate(testECDSAP384Cert.Certificate))
	check("client", newConn(t, false, config).processCertsFromClient(testECDSAP256Cert),
		newConn(t, false, config).processCertsFromClient(testECDSAP384Cert))
}

func TestPolicyEarlyData(t *testing.T) {
	setPolicy(t, "all", "all")
	// run establishes a session with the given key exchange and early data
	// enabled, like TestQUICEarlyData, then resumes it with tlskex=no256ecc.
	// If unrecorded is set, the client's session loses its key exchange,
	// like one that went through SessionState.Bytes.
	run := func(t *testing.T, curve CurveID, unrecorded bool) {
		clientConfig := &QUICConfig{TLSConfig: testConfigClient.Clone()}
		clientConfig.TLSConfig.MinVersion = VersionTLS13
		clientConfig.TLSConfig.ClientSessionCache = NewLRUClientSessionCache(1)
		clientConfig.TLSConfig.NextProtos = []string{"h3"}
		clientConfig.TLSConfig.CurvePreferences = []CurveID{curve}
		serverConfig := &QUICConfig{TLSConfig: testConfigServer.Clone()}
		serverConfig.TLSConfig.MinVersion = VersionTLS13
		serverConfig.TLSConfig.NextProtos = []string{"h3"}

		cli := newTestQUICClient(t, clientConfig)
		cli.conn.SetTransportParameters(nil)
		srv := newTestQUICServer(t, serverConfig)
		srv.conn.SetTransportParameters(nil)
		srv.ticketOpts.EarlyData = true
		if err := runTestQUICConnection(context.Background(), cli, srv, nil); err != nil {
			t.Fatalf("error during first connection handshake: %v", err)
		}
		if got := cli.conn.ConnectionState().CurveID; got != curve {
			t.Fatalf("first connection used %v, want %v", got, curve)
		}
		if unrecorded {
			session, ok := clientConfig.TLSConfig.ClientSessionCache.Get(clientConfig.TLSConfig.ServerName)
			if !ok {
				t.Fatal("session not found in the client cache")
			}
			session.session.curveID = 0
		}

		clientConfig.TLSConfig.CurvePreferences = []CurveID{CurveP384}
		setPolicy(t, "no256ecc", "all")
		cli = newTestQUICClient(t, clientConfig)
		cli.conn.SetTransportParameters(nil)
		srv = newTestQUICServer(t, serverConfig)
		srv.conn.SetTransportParameters(nil)
		if err := runTestQUICConnection(context.Background(), cli, srv, nil); err != nil {
			t.Fatalf("error during second connection handshake: %v", err)
		}
		if !cli.conn.ConnectionState().DidResume {
			t.Errorf("second connection did not use session resumption")
		}
		if got := cli.conn.ConnectionState().CurveID; got != CurveP384 {
			t.Fatalf("second connection used %v, want %v", got, CurveP384)
		}
		cliSecret := cli.writeSecret[QUICEncryptionLevelEarly]
		if cliSecret.secret == nil {
			t.Errorf("client did not receive early data write secret")
		}
		srvSecret := srv.readSecret[QUICEncryptionLevelEarly]
		if srvSecret.secret == nil {
			t.Errorf("server did not receive early data read secret")
		}
		if cliSecret.suite != srvSecret.suite || !bytes.Equal(cliSecret.secret, srvSecret.secret) {
			t.Errorf("client early data secret does not match server")
		}
		if cli.earlyDataRejected {
			t.Errorf("client received QUICEarlyDataRejected")
		}
	}

	// Early data is accepted regardless of whether the original key exchange
	// is allowed or known, while the fresh key exchange must satisfy tlskex.
	t.Run("server", func(t *testing.T) { run(t, X25519MLKEM768, false) })
	t.Run("client", func(t *testing.T) { run(t, CurveP256, false) })
	t.Run("client/unrecorded", func(t *testing.T) { run(t, X25519MLKEM768, true) })
}

func testECHKey(t *testing.T, id uint8, kem hpke.KEM) EncryptedClientHelloKey {
	t.Helper()
	priv, err := kem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddUint16(extensionEncryptedClientHello)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(kem.ID())
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(priv.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x0001) // HKDF-SHA256
			b.AddUint16(0x0001) // AES-128-GCM
		})
		b.AddUint8(32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("public.example")) })
		b.AddUint16(0) // extensions
	})
	return EncryptedClientHelloKey{Config: b.BytesOrPanic(), PrivateKey: privBytes, SendAsRetry: true}
}

func testECHConfigList(keys ...EncryptedClientHelloKey) []byte {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, k := range keys {
			b.AddBytes(k.Config)
		}
	})
	return b.BytesOrPanic()
}

func testECHConfigs(keys ...EncryptedClientHelloKey) (clientConfig, serverConfig *Config) {
	clientConfig, serverConfig = testConfigClient.Clone(), testConfigServer.Clone()
	clientConfig.MinVersion = VersionTLS13
	clientConfig.ServerName = "test.golang.example"
	clientConfig.EncryptedClientHelloConfigList = testECHConfigList(keys...)
	serverConfig.EncryptedClientHelloKeys = keys
	return clientConfig, serverConfig
}

func TestPolicyECH(t *testing.T) {
	x25519 := testECHKey(t, 1, hpke.DHKEM(ecdh.X25519()))
	p256 := testECHKey(t, 2, hpke.DHKEM(ecdh.P256()))
	p384 := testECHKey(t, 3, hpke.DHKEM(ecdh.P384()))
	p521 := testECHKey(t, 4, hpke.DHKEM(ecdh.P521()))
	mlkem768 := testECHKey(t, 5, hpke.MLKEM768())
	mlkem1024 := testECHKey(t, 6, hpke.MLKEM1024())
	mlkem768X25519 := testECHKey(t, 7, hpke.MLKEM768X25519())
	mlkem768P256 := testECHKey(t, 8, hpke.MLKEM768P256())
	mlkem1024P384 := testECHKey(t, 9, hpke.MLKEM1024P384())
	all := []EncryptedClientHelloKey{x25519, p256, p384, p521, mlkem768, mlkem1024,
		mlkem768X25519, mlkem768P256, mlkem1024P384}
	classical := []EncryptedClientHelloKey{x25519, p256, p384, p521}
	type keys = []EncryptedClientHelloKey

	tests := []struct {
		name string
		kex  string
		keys keys
		// allowed are the keys allowed by the policy, which are sent as retry
		// configs. If there are none, the client can't use ECH.
		allowed keys
	}{
		{"all", "all", all, all},
		{"no256ecc", "no256ecc", all, keys{p384, p521, mlkem768, mlkem1024, mlkem768X25519, mlkem768P256, mlkem1024P384}},
		{"pq", "pq", all, keys{mlkem768, mlkem1024, mlkem768X25519, mlkem768P256, mlkem1024P384}},
		{"pq/Classical", "pq", classical, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setPolicy(t, test.kex, "all")

			var wantRetry []byte
			if test.allowed != nil {
				wantRetry = testECHConfigList(test.allowed...)
			}
			if retry, err := buildRetryConfigList(test.keys); err != nil || !bytes.Equal(retry, wantRetry) {
				t.Errorf("got retry configs %x, %v, want %x", retry, err, wantRetry)
			}

			// The server skips disallowed keys, so if ECH is accepted the
			// client picked an allowed config.
			clientConfig, serverConfig := testECHConfigs(test.keys...)
			ss, cs, err := testHandshake(t, clientConfig, serverConfig)
			if test.allowed == nil {
				if err == nil || !strings.Contains(err.Error(), "no valid configs") {
					t.Errorf("got error %v, want no valid configs", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !ss.ECHAccepted || !cs.ECHAccepted {
				t.Errorf("ECH not accepted: server %v, client %v", ss.ECHAccepted, cs.ECHAccepted)
			}
		})
	}

	// A config that can't be parsed is sent as a retry config without the
	// policy, as before, but not with it, as its KEM is unknown.
	t.Run("retry/invalid", func(t *testing.T) {
		invalid := EncryptedClientHelloKey{Config: []byte{1, 2, 3}, SendAsRetry: true}
		for kex, want := range map[string][]byte{
			"all": testECHConfigList(invalid, mlkem768),
			"pq":  testECHConfigList(mlkem768),
		} {
			setPolicy(t, kex, "all")
			if got, err := buildRetryConfigList(keys{invalid, mlkem768}); err != nil || !bytes.Equal(got, want) {
				t.Errorf("tlskex=%s: got retry configs %x, %v, want %x", kex, got, err, want)
			}
		}
	})

	// A server must not decrypt a ClientHello encrypted to a disallowed key.
	// A client with the same policy never sends one, so capture one without
	// the policy and process it with it.
	t.Run("server", func(t *testing.T) {
		setPolicy(t, "all", "all")
		clientConfig, serverConfig := testECHConfigs(x25519)
		c, s := localPipe(t)
		defer c.Close()
		defer s.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			Client(c, clientConfig).Handshake()
		}()
		header := make([]byte, recordHeaderLen)
		if _, err := io.ReadFull(s, header); err != nil {
			t.Fatal(err)
		}
		record := make([]byte, int(header[3])<<8|int(header[4]))
		if _, err := io.ReadFull(s, record); err != nil {
			t.Fatal(err)
		}
		c.Close()
		<-done // the client reads the policy
		outer := new(clientHelloMsg)
		if !outer.unmarshal(record) {
			t.Fatal("failed to parse ClientHello")
		}

		server := Server(nil, serverConfig)
		hello, ech, err := server.processECHClientHello(outer, keys{x25519})
		if err != nil || hello == outer || ech == nil || !server.echAccepted {
			t.Fatalf("ECH not accepted without policy: %v", err)
		}

		setPolicy(t, "no256ecc", "all")
		server = Server(nil, serverConfig)
		hello, ech, err = server.processECHClientHello(outer, keys{x25519})
		if err != nil {
			t.Fatal(err)
		}
		if hello != outer || ech != nil || server.echAccepted {
			t.Error("server accepted ECH with a disallowed KEM")
		}
	})
}
