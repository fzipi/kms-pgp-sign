// kms-pgp-sign writes OpenPGP detached signatures (.asc) for files, using an
// RSA signing subkey whose private key lives in AWS KMS.
//
// usage: kms-pgp-sign -key <kms key id or alias> -public-key <security.asc> -subkey <16-hex key id> FILE...
package main

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// kmsSigner makes a KMS key usable wherever Go expects a crypto.Signer.
type kmsSigner struct {
	client *kms.Client
	keyID  string
	pub    *rsa.PublicKey
}

func (s *kmsSigner) Public() crypto.PublicKey { return s.pub }

func (s *kmsSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA512 {
		return nil, fmt.Errorf("unexpected hash %v", opts.HashFunc())
	}
	out, err := s.client.Sign(context.Background(), &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
	})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

// findSubkey returns the public packet of the subkey with the given key ID.
func findSubkey(path string, id uint64) (*packet.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ents, err := openpgp.ReadArmoredKeyRing(f)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		for _, sk := range e.Subkeys {
			if sk.PublicKey.KeyId == id {
				return sk.PublicKey, nil
			}
		}
	}
	return nil, fmt.Errorf("subkey %016X not found in %s", id, path)
}

// signFile writes an armored detached signature made by the KMS-held subkey.
func signFile(path string, priv *packet.PrivateKey) error {
	sig := &packet.Signature{
		Version:           4,
		SigType:           packet.SigTypeBinary,
		PubKeyAlgo:        packet.PubKeyAlgoRSA,
		Hash:              crypto.SHA512,
		CreationTime:      time.Now(),
		IssuerKeyId:       &priv.KeyId,
		IssuerFingerprint: priv.Fingerprint,
	}
	h, err := sig.PrepareSign(nil)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if err := sig.Sign(h, priv, nil); err != nil {
		return err
	}
	out, err := os.OpenFile(path+".asc", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	w, err := armor.Encode(out, "PGP SIGNATURE", nil)
	if err != nil {
		return err
	}
	if err := sig.Serialize(w); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = out.WriteString("\n")
	return err
}

func run() error {
	keyID := flag.String("key", "", "KMS key ID, ARN or alias")
	pubPath := flag.String("public-key", "", "armored public key (security.asc)")
	subHex := flag.String("subkey", "", "16-hex-digit ID of the signing subkey")
	flag.Parse()
	if *keyID == "" || *pubPath == "" || *subHex == "" || flag.NArg() == 0 {
		return errors.New("usage: kms-pgp-sign -key K -public-key FILE -subkey ID FILE...")
	}
	id, err := strconv.ParseUint(*subHex, 16, 64)
	if err != nil {
		return fmt.Errorf("bad -subkey: %w", err)
	}
	sub, err := findSubkey(*pubPath, id)
	if err != nil {
		return err
	}

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	client := kms.NewFromConfig(cfg)
	pk, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(*keyID)})
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(pk.PublicKey)
	if err != nil {
		return err
	}
	rsaPub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return errors.New("KMS key is not RSA")
	}
	if !rsaPub.Equal(sub.PublicKey) {
		return errors.New("KMS key does not match the published subkey")
	}

	// NewSignerPrivateKey only accepts concrete key types, but signing goes
	// through crypto.Signer. Reusing the published subkey's public packet keeps
	// its creation time, and so its key ID and fingerprint, exactly as published.
	priv := &packet.PrivateKey{
		PublicKey:  *sub,
		PrivateKey: &kmsSigner{client: client, keyID: *keyID, pub: rsaPub},
	}
	for _, f := range flag.Args() {
		if err := signFile(f, priv); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		fmt.Printf("signed %s -> %s.asc\n", f, f)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "kms-pgp-sign:", err)
		os.Exit(1)
	}
}
