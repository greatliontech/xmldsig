package xmldsig

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestTimeStampDelay(t *testing.T) {
	// EN 319 102-1 §5.5.4 step 5: best-signature-time must be within Policy.TimeStampDelay after the
	// claimed SigningTime, else INDETERMINATE/SIG_CONSTRAINTS_FAILURE.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signingTime := time.Unix(1700000000, 0)
	const delay = time.Hour

	check := func(t *testing.T, tsOffset time.Duration, wantPassed bool) {
		doc := parseDoc(t, `<doc><content>x</content></doc>`)
		sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: signingTime}}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		tsa := newTestTSA(t)
		tsa.now = signingTime.Add(tsOffset)
		if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatal(err)
		}
		policy := DefaultPolicy()
		policy.TimeStampDelay = delay
		v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: policy, Now: func() time.Time { return signingTime.Add(48 * time.Hour) }}
		rep := v.ValidateSignatureLTV(doc, sigEl)
		if wantPassed {
			if rep.Indication != Passed {
				t.Errorf("timestamp at +%v: got %s/%s, want TOTAL-PASSED (detail: %s)", tsOffset, rep.Indication, rep.SubIndication, rep.Detail)
			}
		} else if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
			t.Errorf("timestamp at +%v: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE", tsOffset, rep.Indication, rep.SubIndication)
		}
	}
	t.Run("within delay", func(t *testing.T) { check(t, 30*time.Minute, true) })
	t.Run("exceeds delay", func(t *testing.T) { check(t, 2*time.Hour, false) })
}
