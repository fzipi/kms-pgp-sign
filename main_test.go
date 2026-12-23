package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// localSigner hides the concrete key type behind crypto.Signer, the same way
// kmsSigner does, so the tests exercise the code path used with KMS.
type localSigner struct{ key *rsa.PrivateKey }

func (s localSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (s localSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

func newTestKey(t *testing.T) (*packet.PublicKey, *packet.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := packet.NewRSAPublicKey(time.Now().Add(-time.Hour), &k.PublicKey)
	return pub, &packet.PrivateKey{PublicKey: *pub, PrivateKey: localSigner{k}}
}

func readSignature(t *testing.T, path string) *packet.Signature {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	block, err := armor.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "PGP SIGNATURE" {
		t.Fatalf("armor type %q", block.Type)
	}
	p, err := packet.Read(block.Body)
	if err != nil {
		t.Fatal(err)
	}
	sig, ok := p.(*packet.Signature)
	if !ok {
		t.Fatalf("packet is %T, not a signature", p)
	}
	return sig
}

func verify(pub *packet.PublicKey, sig *packet.Signature, data []byte) error {
	h := sig.Hash.New()
	h.Write(data)
	return pub.VerifySignature(h, sig)
}

func TestSignFile(t *testing.T) {
	pub, priv := newTestKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "release.tar.gz")
	data := []byte("release archive contents\n")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := signFile(path, priv); err != nil {
		t.Fatal(err)
	}
	sig := readSignature(t, path+".asc")

	if sig.SigType != packet.SigTypeBinary || sig.Hash != crypto.SHA512 {
		t.Errorf("signature type %v hash %v, want binary/SHA-512", sig.SigType, sig.Hash)
	}
	if sig.IssuerKeyId == nil || *sig.IssuerKeyId != pub.KeyId {
		t.Errorf("issuer key ID does not match the signing key")
	}
	if err := verify(pub, sig, data); err != nil {
		t.Errorf("signature does not verify: %v", err)
	}
	if err := verify(pub, sig, append(data, 'x')); err == nil {
		t.Error("signature verifies over tampered data")
	}
}

func TestSignFileKeepsExistingSignature(t *testing.T) {
	_, priv := newTestKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "release.zip")
	if err := os.WriteFile(path, []byte("zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".asc", []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signFile(path, priv); err == nil {
		t.Fatal("signFile overwrote an existing .asc")
	}
	got, _ := os.ReadFile(path + ".asc")
	if string(got) != "existing" {
		t.Error("existing .asc was changed")
	}
}
