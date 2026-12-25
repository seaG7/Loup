package astcore

import "testing"

func TestWave15CSharpClassFieldReceiverAndContainerMinHashSkip(t *testing.T) {
	src := []byte(`
namespace SampleGame.Core {
    public class CombatActor {
        private readonly HealthService _health;
        public ArmorService Armor { get; }

        public void OnHit(int dmg) {
            _health.TakeDamage(dmg);
            Armor.Absorb(dmg);
        }
    }
}
`)
	ff, err := NewParser().ParseFile("Assets/Scripts/CombatActor.cs", src)
	if err != nil || ff == nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	foundHealthCall := false
	foundArmorCall := false
	for _, r := range ff.Refs {
		if r.Kind == "call" && r.Name == "TakeDamage" && r.Qualifier == "HealthService" {
			foundHealthCall = true
		}
		if r.Kind == "call" && r.Name == "Absorb" && r.Qualifier == "ArmorService" {
			foundArmorCall = true
		}
	}
	if !foundHealthCall {
		t.Fatalf("expected C# class field receiver `_health.TakeDamage()` to resolve Qualifier=HealthService, got refs=%+v", ff.Refs)
	}
	if !foundArmorCall {
		t.Fatalf("expected C# property receiver `Armor.Absorb()` to resolve Qualifier=ArmorService, got refs=%+v", ff.Refs)
	}

	// Container symbols (class/struct/interface/enum) must skip prod MinHash to save ColdIndex CPU.
	for _, s := range ff.Symbols {
		if s.Kind == "class" && s.HasBodySig {
			t.Errorf("class symbol %q should not compute MinHash BodySig", s.Name)
		}
	}
}
