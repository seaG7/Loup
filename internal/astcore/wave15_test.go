package astcore

import "testing"

func TestWave15ContainerMinHashSkipTypeScript(t *testing.T) {
	src := []byte(`
export class OrderService {
    private readonly pricing: PricingService;

    computeTotal(a: number, b: number): number {
        const sub = a + b;
        const tax = sub * 0.2;
        const fee = sub * 0.05;
        return this.pricing.round(sub + tax + fee);
    }
}
`)
	ff, err := NewParser().ParseFile("src/order.ts", src)
	if err != nil || ff == nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	// Container symbols (class/struct/interface/enum) must skip prod MinHash to save ColdIndex CPU.
	for _, s := range ff.Symbols {
		if s.Kind == "class" && s.HasBodySig {
			t.Errorf("class symbol %q should not compute MinHash BodySig", s.Name)
		}
	}
}
