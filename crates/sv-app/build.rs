fn main() {
    // The Google OAuth client ("Desktop app" type) is built in from the environment
    // (SV_GOOGLE_CLIENT_ID / SV_GOOGLE_CLIENT_SECRET, set from GitHub secrets in CI) or else
    // from the gitignored `.sv_google` in the repository root: line 1 client ID, line 2
    // client secret. Google does not treat a desktop client's secret as confidential, but
    // it is still kept out of the repository.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.sv_google");
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-env-changed=SV_GOOGLE_CLIENT_ID");
    println!("cargo:rerun-if-env-changed=SV_GOOGLE_CLIENT_SECRET");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut lines = text.lines().map(|l| l.trim().to_string());
    let from_env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let id = from_env("SV_GOOGLE_CLIENT_ID").unwrap_or_else(|| lines.next().unwrap_or_default());
    let secret =
        from_env("SV_GOOGLE_CLIENT_SECRET").unwrap_or_else(|| lines.next().unwrap_or_default());
    println!("cargo:rustc-env=SV_GOOGLE_CLIENT_ID={id}");
    println!("cargo:rustc-env=SV_GOOGLE_CLIENT_SECRET={secret}");
    if id.is_empty() {
        println!(
            "cargo:warning=no Google OAuth client (.sv_google or SV_GOOGLE_CLIENT_ID): Google sign-in will not work in this build"
        );
    }
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "android") {
        package_llama();
    }
    tauri_build::build();
}

#[allow(clippy::expect_used, clippy::panic)] // a build that cannot package them must stop
/// Put llama.cpp's shared libraries in the APK, beside the app's own (which Tauri adds):
/// the core ones, one CPU library per ARM generation, and the C++ runtime they need (Tauri only
/// adds that when the app's own library needs it). Cargo runs this before Gradle packs.
fn package_llama() {
    let dir = std::env::var("DEP_LLAMA_BACKENDS_DIR").expect("llama.cpp's dynamic-backends");
    let backends = std::path::PathBuf::from(dir);
    let (abi, triple) = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => ("arm64-v8a", "aarch64-linux-android"),
        Ok("x86_64") => ("x86_64", "x86_64-linux-android"),
        other => panic!("no Android build for {other:?}"),
    };
    let to = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("gen/android/app/src/main/jniLibs")
        .join(abi);
    std::fs::create_dir_all(&to).expect("jniLibs folder");
    println!("cargo:rerun-if-changed={}", to.display());
    let mut cpus = 0;
    for dir in [backends.with_file_name("lib"), backends] {
        for f in std::fs::read_dir(&dir).expect("llama.cpp build output") {
            let f = f.expect("llama.cpp build output").path();
            let name = f.file_name().unwrap_or_default().to_string_lossy();
            if name.ends_with(".so") && name != "libllama-common.so" {
                cpus += usize::from(name.starts_with("libggml-cpu"));
                std::fs::copy(&f, to.join(&*name)).expect("copy llama.cpp library");
            }
        }
    }
    assert!(cpus > 0, "llama.cpp built no CPU library");
    let ndk = std::env::var("ANDROID_NDK").expect("ANDROID_NDK");
    let hosts = std::path::Path::new(&ndk).join("toolchains/llvm/prebuilt");
    let host = std::fs::read_dir(hosts)
        .expect("NDK toolchain")
        .next()
        .expect("NDK toolchain")
        .expect("NDK toolchain")
        .path();
    let cpp = host.join(format!("sysroot/usr/lib/{triple}/libc++_shared.so"));
    std::fs::copy(cpp, to.join("libc++_shared.so")).expect("copy the C++ runtime");
}
