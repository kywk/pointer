package identity

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestCodeStepIsTheMatchedOne(t *testing.T) {
	const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_010, 0)
	current := now.Unix() / 30
	for offset := int64(-2); offset <= 2; offset++ {
		code, err := totp.GenerateCode(seed, time.Unix((current+offset)*30, 0))
		if err != nil {
			t.Fatal(err)
		}
		step, ok := acceptCode(code, seed, now, -1)
		if inside := offset >= -1 && offset <= 1; ok != inside || ok && step != current+offset {
			t.Errorf("offset %d gave %d %v", offset, step-current, ok)
		}
		if _, again := acceptCode(code, seed, now, current+offset); again {
			t.Errorf("offset %d was accepted twice", offset)
		}
	}
}
