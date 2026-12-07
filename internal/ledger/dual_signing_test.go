package ledger_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/cgilbert61/G1-Warrant/internal/crypto"
	"github.com/cgilbert61/G1-Warrant/internal/ledger"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestStep0GoldenVectorFIPS204(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pk: %v", err)
	}
	pkHash := sha256.Sum256(pkBytes)
	const wantPK = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
	if hex.EncodeToString(pkHash[:]) != wantPK {
		t.Fatalf("pk sha256 mismatch: got %x want %s", pkHash, wantPK)
	}
	pae := crypto.PAE(
		"application/vnd.g1163rt.dual-signing-vector.v1+json",
		[]byte(`{"record_id":"g1-step0-golden-vector","signing_profile":"dual:ed25519+ml-dsa-65"}`),
	)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, pae, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sigHash := sha256.Sum256(sig)
	const wantSig = "8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7"
	if hex.EncodeToString(sigHash[:]) != wantSig {
		t.Fatalf("sig sha256 mismatch: got %x want %s", sigHash, wantSig)
	}
	if !mldsa65.Verify(pk, pae, nil, sig) {
		t.Fatal("golden vector verify failed")
	}
	if mldsa65.Verify(pk, pae, []byte("non-empty"), sig) {
		t.Fatal("non-empty ctx must fail verification")
	}
}

func TestWarrantDualSigningAllAcceptanceCriteria(t *testing.T) {
	ctx := context.Background()
	signer, err := crypto.NewEphemeralEd25519Signer()
	if err != nil {
		t.Fatalf("NewEphemeralEd25519Signer: %v", err)
	}
	resolver := signer.DualKeyResolver()

	// 1. Dual-signed standing class, release attestation, and verdict attestation all verify at dual-verified
	classEnv, err := ledger.SignStandingClass(ctx, signer, ledger.StandingClassRecord{
		ClassID:        "sc-prod-patch",
		Name:           "Production Patch Class",
		AllowedActions: []string{"IMAGE_PATCH"},
		MaxBlastRadius: 10,
	})
	if err != nil {
		t.Fatalf("SignStandingClass: %v", err)
	}
	relEnv, err := ledger.SignReleaseAttestation(ctx, signer, ledger.ReleaseAttestation{
		ReleaseID:      "rel-1",
		ServiceID:      "svc-pay",
		ArtifactDigest: "sha256:abcdef",
		WarrantID:      "war-1",
	})
	if err != nil {
		t.Fatalf("SignReleaseAttestation: %v", err)
	}
	verEnv, err := ledger.SignVerdictAttestation(ctx, signer, ledger.VerdictAttestation{
		VerdictID:     "ver-1",
		RemediationID: "rem-1",
		AssuranceTier: "TIER_2_DIFFERENTIAL_TWIN",
		Outcome:       "VERIFIED",
	})
	if err != nil {
		t.Fatalf("SignVerdictAttestation: %v", err)
	}

	for name, env := range map[string]*crypto.Envelope{"class": classEnv, "release": relEnv, "verdict": verEnv} {
		res, err := crypto.VerifyEnvelopeWithPolicy(env, resolver, crypto.DefaultWebAuthnConfig(), true)
		if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
			t.Fatalf("%s not dual-verified: res=%+v err=%v", name, res, err)
		}
	}

	// 2. Tampering with Ed25519 signature fails
	tEd := *verEnv
	tEd.Signatures = append([]crypto.Signature(nil), verEnv.Signatures...)
	edRaw, _ := base64.StdEncoding.DecodeString(tEd.Signatures[0].Sig)
	edRaw[0] ^= 0x01
	tEd.Signatures[0].Sig = base64.StdEncoding.EncodeToString(edRaw)
	res, err := crypto.VerifyEnvelopeWithPolicy(&tEd, resolver, crypto.DefaultWebAuthnConfig(), false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidEd25519 {
		t.Fatalf("expected dual-invalid-ed25519, got res=%+v err=%v", res, err)
	}

	// 3. Tampering with ML-DSA-65 signature fails
	tPQ := *verEnv
	tPQ.Signatures = append([]crypto.Signature(nil), verEnv.Signatures...)
	pqRaw, _ := base64.StdEncoding.DecodeString(tPQ.Signatures[1].Sig)
	pqRaw[0] ^= 0x01
	tPQ.Signatures[1].Sig = base64.StdEncoding.EncodeToString(pqRaw)
	res, err = crypto.VerifyEnvelopeWithPolicy(&tPQ, resolver, crypto.DefaultWebAuthnConfig(), false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualInvalidMLDSA {
		t.Fatalf("expected dual-invalid-mldsa, got res=%+v err=%v", res, err)
	}

	// 4. Artifact claiming dual but missing ML-DSA-65 fails closed
	missingPQ := *verEnv
	missingPQ.Signatures = []crypto.Signature{verEnv.Signatures[0]}
	res, err = crypto.VerifyEnvelopeWithPolicy(&missingPQ, resolver, crypto.DefaultWebAuthnConfig(), false)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualMissingMLDSA {
		t.Fatalf("expected dual-missing-mldsa, got res=%+v err=%v", res, err)
	}

	// 5. Legacy single-signed artifact verifies at single-verified
	legacyEnv, _, err := crypto.NewUnsignedEnvelope(crypto.PayloadTypeVerdictAttestation, map[string]any{
		"verdict_id": "ver-legacy",
		"outcome":    "VERIFIED",
	})
	if err != nil {
		t.Fatalf("legacy envelope: %v", err)
	}
	if err := signer.SignEnvelope(ctx, 1, legacyEnv); err != nil {
		t.Fatalf("legacy sign: %v", err)
	}
	res, err = crypto.VerifyEnvelopeWithPolicy(legacyEnv, resolver, crypto.DefaultWebAuthnConfig(), false)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisSingleVerified {
		t.Fatalf("expected single-verified, got res=%+v err=%v", res, err)
	}

	// 6. With require_dual=true, legacy single-signed artifact is rejected
	res, err = crypto.VerifyEnvelopeWithPolicy(legacyEnv, resolver, crypto.DefaultWebAuthnConfig(), true)
	if err == nil || res.SignatureBasis != crypto.SignatureBasisDualRequired {
		t.Fatalf("expected dual-required, got res=%+v err=%v", res, err)
	}

	// 7. Overlapping dual keypair rotation keeps pre-rotation artifacts verifying
	if _, _, _, _, err := signer.RotateDual(); err != nil {
		t.Fatalf("RotateDual: %v", err)
	}
	res, err = crypto.VerifyEnvelopeWithPolicy(verEnv, resolver, crypto.DefaultWebAuthnConfig(), true)
	if err != nil || res.SignatureBasis != crypto.SignatureBasisDualVerified {
		t.Fatalf("pre-rotation verdict failed after RotateDual: res=%+v err=%v", res, err)
	}

	// 8. Mixed legacy + dual WORM chain verifies end-to-end
	const genesis = "0000000000000000000000000000000000000000000000000000000000000000"
	h1, _ := ledger.ComputeWORMLinkHash(1, genesis, *legacyEnv)
	h2, _ := ledger.ComputeWORMLinkHash(2, h1, *verEnv)
	chain := []ledger.WORMAttestationLink{
		{Seq: 1, PrevHash: genesis, EntryHash: h1, Envelope: *legacyEnv},
		{Seq: 2, PrevHash: h1, EntryHash: h2, Envelope: *verEnv},
	}
	bases, err := ledger.VerifyWORMChainWithPolicy(chain, resolver, false)
	if err != nil || len(bases) != 2 || bases[0] != crypto.SignatureBasisSingleVerified || bases[1] != crypto.SignatureBasisDualVerified {
		t.Fatalf("mixed WORM chain failed: bases=%v err=%v", bases, err)
	}
	if _, err := ledger.VerifyWORMChainWithPolicy(chain, resolver, true); err == nil {
		t.Fatal("expected VerifyWORMChainWithPolicy(requireDual=true) to reject legacy link")
	}
}
