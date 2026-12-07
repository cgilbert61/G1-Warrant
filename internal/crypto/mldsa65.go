package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	AlgMLDSA65 = "ML-DSA-65"

	SigningProfileDual = "dual:ed25519+ml-dsa-65"

	SignatureBasisDualVerified       = "dual-verified"
	SignatureBasisSingleVerified     = "single-verified"
	SignatureBasisDualRequired       = "dual-required"
	SignatureBasisDualMissingMLDSA   = "dual-missing-mldsa"
	SignatureBasisDualMissingEd25519 = "dual-missing-ed25519"
	SignatureBasisDualInvalidMLDSA   = "dual-invalid-mldsa"
	SignatureBasisDualInvalidEd25519 = "dual-invalid-ed25519"
	SignatureBasisSingleInvalid      = "single-invalid"
	SignatureBasisUnsupportedProfile = "unsupported-signing-profile"

	PayloadTypeStandingClass      = "application/vnd.g1163rt.standing-class.v1+json"
	PayloadTypeReleaseAttestation = "application/vnd.g1163rt.release-attestation.v1+json"
	PayloadTypeVerdictAttestation = "application/vnd.g1163rt.verdict-attestation.v1+json"
)

// DualVerifyResult captures the cryptographic signature_basis and verified key IDs for a DSSE envelope.
type DualVerifyResult struct {
	KeyID          string `json:"key_id,omitempty"`
	MLDSAKeyID     string `json:"mldsa_key_id,omitempty"`
	SigningProfile string `json:"signing_profile,omitempty"`
	SignatureBasis string `json:"signature_basis"`
}

// DualEnvelopeSigner is an optional interface implemented by kernel signers that hold an ML-DSA-65 keypair.
type DualEnvelopeSigner interface {
	EnvelopeSigner
	MLDSAPublicKey() PrincipalKey
	DualKeyResolver() KeyResolver
	RotateDual() (oldEdKeyID, newEdKeyID, oldPQKeyID, newPQKeyID string, err error)
}

// GenerateMLDSA65KernelKey creates a fresh random FIPS 204 ML-DSA-65 kernel keypair.
func GenerateMLDSA65KernelKey() (PrincipalKey, *mldsa65.PrivateKey, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return PrincipalKey{}, nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return PrincipalKey{}, nil, err
	}
	fp := SHA256Hex(pubBytes)
	pk := PrincipalKey{
		PrincipalID:    "sys-warrantd-kernel",
		Email:          "kernel-seal@g1163rt.sec",
		DisplayName:    "G1-Warrant Kernel ML-DSA-65 Seal",
		Role:           RoleAttestationKernel,
		KeyID:          "kernel-mldsa65-" + fp[:12],
		Alg:            AlgMLDSA65,
		PublicKeyBytes: pubBytes,
		KeyFingerprint: fp,
	}
	return pk, priv, nil
}

// SeededMLDSA65KernelKey derives a deterministic FIPS 204 ML-DSA-65 keypair for local CI/dev reproducibility.
func SeededMLDSA65KernelKey(seedStr string) (PrincipalKey, *mldsa65.PrivateKey) {
	sum := sha256.Sum256([]byte("g1-warrant-mldsa65:" + seedStr))
	pub, priv := mldsa65.NewKeyFromSeed(&sum)
	pubBytes, _ := pub.MarshalBinary()
	fp := SHA256Hex(pubBytes)
	pk := PrincipalKey{
		PrincipalID:    "sys-warrantd-kernel",
		Email:          "kernel-seal@g1163rt.sec",
		DisplayName:    "G1-Warrant Dev Seeded ML-DSA-65 Seal",
		Role:           RoleAttestationKernel,
		KeyID:          "kernel-mldsa65-" + fp[:12],
		Alg:            AlgMLDSA65,
		PublicKeyBytes: pubBytes,
		KeyFingerprint: fp,
	}
	return pk, priv
}

// SignMLDSA65 appends a final FIPS 204 ML-DSA-65 (ctx = "") signature over PAE(e.PayloadType, rawPayload).
func (e *Envelope) SignMLDSA65(slot int, pk PrincipalKey, priv *mldsa65.PrivateKey) error {
	if priv == nil {
		return errors.New("nil ml-dsa-65 private key")
	}
	rawPayload, err := e.DecodePayload()
	if err != nil {
		return err
	}
	pae := PAE(e.PayloadType, rawPayload)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, pae, nil, true, sig); err != nil {
		return fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	e.Signatures = append(e.Signatures, Signature{
		Slot:           slot,
		KeyID:          pk.KeyID,
		Alg:            AlgMLDSA65,
		Role:           pk.Role,
		PrincipalID:    pk.PrincipalID,
		PrincipalEmail: pk.Email,
		KeyFingerprint: pk.KeyFingerprint,
		Sig:            base64.StdEncoding.EncodeToString(sig),
		SignedAt:       time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

// ExtractSigningProfile extracts the signing_profile field from a JSON payload if present.
func ExtractSigningProfile(rawPayload []byte) string {
	var m map[string]any
	if err := json.Unmarshal(rawPayload, &m); err != nil {
		return ""
	}
	if p, ok := m["signing_profile"].(string); ok {
		return strings.TrimSpace(p)
	}
	return ""
}

// VerifyMLDSA65Signature verifies raw FIPS 204 ML-DSA-65 (ctx = "") signature bytes against raw 1952-byte pubkey.
func VerifyMLDSA65Signature(pubBytes, pae, sigBytes []byte) bool {
	if len(pubBytes) != mldsa65.PublicKeySize || len(sigBytes) != mldsa65.SignatureSize {
		return false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pubBytes); err != nil {
		return false
	}
	return mldsa65.Verify(&pk, pae, nil, sigBytes)
}

// VerifyEnvelopeWithPolicy verifies a DSSE envelope according to its signed signing_profile and requireDual policy.
func VerifyEnvelopeWithPolicy(env *Envelope, resolver KeyResolver, webauthnCfg WebAuthnConfig, requireDual bool) (DualVerifyResult, error) {
	if env == nil || len(env.Signatures) == 0 {
		return DualVerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("DSSE envelope has no signatures")
	}
	raw, err := env.DecodePayload()
	if err != nil {
		return DualVerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("decode payload: %w", err)
	}
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return DualVerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("canonicalize payload: %w", err)
	}
	if string(canon) != string(raw) {
		return DualVerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("payload is not RFC 8785 JCS canonical")
	}

	profile := ExtractSigningProfile(raw)
	resolveAlg := func(s Signature) string {
		if s.Alg != "" {
			return s.Alg
		}
		if pk, err := resolver.ResolveKey(s.KeyID); err == nil && pk != nil && pk.Alg != "" {
			return pk.Alg
		}
		return AlgEd25519
	}

	switch profile {
	case "":
		for _, s := range env.Signatures {
			if resolveAlg(s) != AlgEd25519 {
				continue
			}
			pk, err := resolver.ResolveKey(s.KeyID)
			if err != nil {
				continue
			}
			if err := VerifySingleSignature(env.PayloadType, raw, s, pk, webauthnCfg); err == nil {
				if requireDual {
					return DualVerifyResult{
						KeyID:          s.KeyID,
						SignatureBasis: SignatureBasisDualRequired,
					}, errors.New("require_dual policy enabled: legacy single-signed envelope rejected")
				}
				return DualVerifyResult{
					KeyID:          s.KeyID,
					SignatureBasis: SignatureBasisSingleVerified,
				}, nil
			}
		}
		return DualVerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("no valid Ed25519 signature found")

	case SigningProfileDual:
		var edSigs, pqSigs []Signature
		for _, s := range env.Signatures {
			switch resolveAlg(s) {
			case AlgEd25519:
				edSigs = append(edSigs, s)
			case AlgMLDSA65:
				pqSigs = append(pqSigs, s)
			}
		}
		if len(edSigs) == 0 {
			return DualVerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingEd25519}, errors.New("dual profile missing Ed25519 signature")
		}
		if len(pqSigs) == 0 {
			return DualVerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingMLDSA}, errors.New("dual profile missing ML-DSA-65 signature")
		}
		var edKID string
		for _, s := range edSigs {
			pk, err := resolver.ResolveKey(s.KeyID)
			if err != nil {
				continue
			}
			if err := VerifySingleSignature(env.PayloadType, raw, s, pk, webauthnCfg); err == nil {
				edKID = s.KeyID
				break
			}
		}
		if edKID == "" {
			return DualVerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidEd25519}, errors.New("dual profile Ed25519 signature invalid")
		}
		var pqKID string
		for _, s := range pqSigs {
			pk, err := resolver.ResolveKey(s.KeyID)
			if err != nil {
				continue
			}
			if err := VerifySingleSignature(env.PayloadType, raw, s, pk, webauthnCfg); err == nil {
				pqKID = s.KeyID
				break
			}
		}
		if pqKID == "" {
			return DualVerifyResult{KeyID: edKID, SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidMLDSA}, errors.New("dual profile ML-DSA-65 signature invalid")
		}
		return DualVerifyResult{
			KeyID:          edKID,
			MLDSAKeyID:     pqKID,
			SigningProfile: profile,
			SignatureBasis: SignatureBasisDualVerified,
		}, nil

	default:
		return DualVerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisUnsupportedProfile}, fmt.Errorf("unsupported signing_profile %q", profile)
	}
}

// RotatingKeyResolver is a thread-safe overlapping key resolver for Ed25519 + ML-DSA-65 keys.
type RotatingKeyResolver struct {
	mu   sync.RWMutex
	keys map[string]*PrincipalKey
}

func NewRotatingKeyResolver(initial ...PrincipalKey) *RotatingKeyResolver {
	r := &RotatingKeyResolver{keys: make(map[string]*PrincipalKey)}
	for _, k := range initial {
		kc := k
		r.keys[kc.KeyID] = &kc
	}
	return r
}

func (r *RotatingKeyResolver) Add(k PrincipalKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kc := k
	r.keys[kc.KeyID] = &kc
}

func (r *RotatingKeyResolver) ResolveKey(keyID string) (*PrincipalKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pk, ok := r.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("unknown keyid %q", keyID)
	}
	return pk, nil
}
