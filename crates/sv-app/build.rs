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
    let secret = from_env("SV_GOOGLE_CLIENT_SECRET")
        .unwrap_or_else(|| lines.next().unwrap_or_default());
    println!("cargo:rustc-env=SV_GOOGLE_CLIENT_ID={id}");
    println!("cargo:rustc-env=SV_GOOGLE_CLIENT_SECRET={secret}");
    if id.is_empty() {
        println!(
            "cargo:warning=no Google OAuth client (.sv_google or SV_GOOGLE_CLIENT_ID): Google sign-in will not work in this build"
        );
    }
    tauri_build::build();
}
