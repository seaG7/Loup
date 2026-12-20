package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverWorkspaceNestedUnityMixedMonorepoAndRoles(t *testing.T) {
	// 1. Depth-2 nested Unity project (like SampleGame/UnityProject/)
	dir := t.TempDir()
	unityRoot := filepath.Join(dir, "MyGame", "MyGame")
	_ = os.MkdirAll(filepath.Join(unityRoot, "ProjectSettings"), 0o755)
	_ = os.MkdirAll(filepath.Join(unityRoot, "Assets", "Scripts"), 0o755)
	_ = os.MkdirAll(filepath.Join(unityRoot, "Packages"), 0o755)
	_ = os.WriteFile(filepath.Join(unityRoot, "ProjectSettings", "ProjectVersion.txt"), []byte("m_EditorVersion: 6000.0.1f1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(unityRoot, "Packages", "manifest.json"), []byte(`{"dependencies":{}}`), 0o644)
	// Unity-generated .sln/.csproj inside the Unity root MUST NOT create a second .NET unit!
	_ = os.WriteFile(filepath.Join(unityRoot, "MyGame.sln"), []byte(""), 0o644)
	_ = os.WriteFile(filepath.Join(unityRoot, "Assembly-CSharp.csproj"), []byte("<Project/>"), 0o644)

	topo := DiscoverWorkspace(dir)
	if topo.Kind != ArchetypeUnity {
		t.Fatalf("expected nested depth-2 Unity archetype, got %+v", topo)
	}
	if topo.PrimaryRoot != "MyGame/MyGame" {
		t.Fatalf("expected PrimaryRoot=MyGame/MyGame, got %q", topo.PrimaryRoot)
	}
	if topo.HasCLITestRunner || topo.NeedsCI || !topo.NeedsLockfile {
		t.Fatalf("unexpected Unity flags: cli=%v ci=%v lock=%v", topo.HasCLITestRunner, topo.NeedsCI, topo.NeedsLockfile)
	}
	if len(topo.Units) != 1 {
		t.Fatalf("expected 1 unit, got %d: %+v", len(topo.Units), topo.Units)
	}
	info := DetectArchetype(dir)
	if info.Kind != ArchetypeUnity || info.ProjectRoot != "MyGame/MyGame" || len(info.DefaultVendoredGlobs) == 0 {
		t.Fatalf("DetectArchetype parity mismatch: %+v", info)
	}

	// 2. Mixed monorepo: backend (.NET) + client (nested Unity)
	mix := t.TempDir()
	_ = os.MkdirAll(filepath.Join(mix, "backend"), 0o755)
	_ = os.WriteFile(filepath.Join(mix, "backend", "Api.csproj"), []byte("<Project/>"), 0o644)
	_ = os.MkdirAll(filepath.Join(mix, "client", "Game", "ProjectSettings"), 0o755)
	_ = os.WriteFile(filepath.Join(mix, "client", "Game", "ProjectSettings", "ProjectVersion.txt"), []byte("6000.0\n"), 0o644)

	mixTopo := DiscoverWorkspace(mix)
	if mixTopo.Kind != ArchetypeMonorepo || !mixTopo.HasCLITestRunner || len(mixTopo.Units) != 2 {
		t.Fatalf("expected mixed monorepo with 2 units, got %+v", mixTopo)
	}
	if u, ok := mixTopo.UnitForPath("client/Game/Assets/Tests/FooTests.cs"); !ok || u.Kind != ArchetypeUnity {
		t.Fatalf("expected Unity unit for client/Game path, got ok=%v unit=%+v", ok, u)
	}
	if u, ok := mixTopo.UnitForPath("backend/Tests/ApiTests.cs"); !ok || u.Kind != ArchetypeBackend {
		t.Fatalf("expected Backend unit for backend path, got ok=%v unit=%+v", ok, u)
	}

	// 3. Embedded firmware (platformio.ini)
	emb := t.TempDir()
	_ = os.WriteFile(filepath.Join(emb, "platformio.ini"), []byte("[env:esp32]\n"), 0o644)
	if eTopo := DiscoverWorkspace(emb); eTopo.Kind != ArchetypeEmbedded || eTopo.NeedsCI || eTopo.NeedsLockfile {
		t.Fatalf("expected embedded archetype, got %+v", eTopo)
	}

	// 4. FileRole classification (case-safe: JS monorepo `packages/` MUST stay RoleFirstParty!)
	cases := []struct {
		p    string
		want FileRole
	}{
		{"packages/auth/src/index.ts", RoleFirstParty},
		{"Assets/Scripts/Gameplay/Actions/Weapon.cs", RoleFirstParty},
		{"SampleGame/UnityProject/Assets/Plugins/ThirdPartyLib/Runtime/Lib.cs", RoleVendored},
		{"vendor/github.com/foo/bar.go", RoleVendored},
		{"third_party/zlib/adler32.c", RoleVendored},
		{"ios/Pods/Alamofire/Source/Session.swift", RoleVendored},
		{"api/v1/orders.pb.go", RoleGenerated},
		{"Assets/Scripts/GeneratedHelper.Generated.cs", RoleGenerated},
		{"lib/models/user.freezed.dart", RoleGenerated},
		{"Assets/Scripts/Foo.cs.meta", RoleAsset},
		{"Assets/Prefabs/Prop.prefab", RoleAsset},
		{"Assets/Models/Sample.vox", RoleAsset},
	}
	for _, tc := range cases {
		if got := ClassifyFileRole(tc.p); got != tc.want {
			t.Errorf("ClassifyFileRole(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
}
