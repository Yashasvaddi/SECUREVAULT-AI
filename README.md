# SecureVault AI

**Website and downloads: [securevaultai.yashasvaddi.me](https://securevaultai.yashasvaddi.me/)**
(Windows; Mac and Android previews)

An app that keeps your documents encrypted in your own Google Drive and
answers questions about them with an AI that runs on your computer. Everything is
encrypted on the device first: Drive only ever stores ciphertext, and there is no server
of ours.

[![Watch the 60-second SecureVault AI ad on YouTube](docs/ad-thumbnail.jpg)](https://youtu.be/HE0YR-0Jp_A)

**[▶ Watch the 60-second ad on YouTube](https://youtu.be/HE0YR-0Jp_A)**

## Download

Get the latest `SecureVault.AI_x.y.z_x64-setup.exe` from the **Releases** page of this
repository, run it, and sign in with Google. No administrator rights are needed. The
installer is not code-signed yet, so Windows SmartScreen may say the publisher is unknown:
choose **More info**, then **Run anyway**. See the [code signing policy](https://securevaultai.yashasvaddi.me/code-signing.html).

## How it works

- **Sign in:** Google sign-in, then a vault password. The password derives the keys
  (Argon2id) and never leaves the computer. "Remember this device" keeps the vault key in
  Windows Credential Manager. Without internet, the last vault opens offline (read and ask
  only).
- **Storage:** a "SecureVault AI" folder in the user's Drive (`drive.file` scope) holds
  `vault.sv` (wrapped key and encrypted profile), one `<id>.sve` per document (AES-256-GCM),
  and `index.sv`, an encrypted index of document text and embeddings. Images go in an
  `Images` subfolder, also as `<id>.sve`. Image folders you create in the app are folders
  inside `Images`; their names are readable in Drive.
- **Delete:** deleting a document removes its `.sve` from Drive permanently, rewrites the
  index without its text and embeddings, deletes Drive's older revisions of the index, and
  overwrites the local copy.
- **AI:** chosen per device. **Built-in:** llama.cpp inside the app (Vulkan GPU, CPU
  fallback). On first use it downloads Qwen3-4B-Instruct-2507 Q4_K_M (answers) and
  nomic-embed-text v1.5 Q8_0 (search), 2.6 GB in total, pinned by SHA-256. **Ollama:** uses
  the models already installed in a local Ollama (`nomic-embed-text` plus any chat model).
  On Android the built-in model is Qwen3 1.7B Q4_0 (1.1 GB), and Ollama is not available.
- **PDFs on Android** are drawn by [PDF.js](https://github.com/mozilla/pdf.js) (Apache-2.0, in
  `crates/sv-app/ui/pdfjs`), on the phone.
- **Images (optional):** an Images section for photos and scans (JPEG, PNG, WebP, GIF,
  BMP), encrypted like documents, with a preview kept inside the encrypted index. Nothing is
  downloaded until the user turns the image vault on. That fetches LAION CLIP ViT-B/32
  (303 MB, MIT; converted by [`tools/clip_models.py`](tools/clip_models.py), pinned by
  SHA-256), which runs in pure Rust ([tract](https://github.com/sonos/tract)), so pictures can
  be found by describing them as well as by name.

## Layout

| Path | Contents |
|---|---|
| `crates/sv-core` | Cryptography: key hierarchy, Argon2id/HKDF, key wrapping, SVE1 envelopes |
| `crates/sv-client` | Vault logic: Google OAuth, Drive, encrypted index, text extraction, local AI |
| `crates/sv-app` | Tauri 2 desktop app (UI in `ui/`) |
| `fixtures/sve1` | Known-answer test vectors used by `sv-core`'s tests |
| `build.cmd` | Build wrapper that sets up MSVC, Ninja, LLVM and the Vulkan SDK |
| `.github/workflows/release.yml` | Builds the installer on GitHub and publishes it as a Release |

## Requirements (Windows 10/11 x64)

- Rust via `rustup` (`rust-toolchain.toml` pins the version).
- Visual Studio 2022 Build Tools, "Desktop development with C++".
- CMake and Ninja on `PATH`.
- LLVM (`winget install LLVM.LLVM`) and the Vulkan SDK (`winget install KhronosGroup.VulkanSDK`).
- A Google OAuth "Desktop app" client: put its client ID on line 1 and secret on line 2
  of `.sv_google` in the repository root (gitignored); `build.rs` builds them into the app.

## Build, run, test

```bat
build.cmd run -p sv-app
build.cmd test --workspace
build.cmd clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

`build.cmd` builds into `C:\svt` (set `CARGO_TARGET_DIR` to change it): MSBuild cannot
handle llama.cpp's paths under a long project folder.

Tests that need real models are ignored by default:

```bat
set SV_MODELS=%LOCALAPPDATA%\ai.securevault.salvage\models
build.cmd test -p sv-client --test e2e -- --ignored builtin
```

`bench/` holds made-up documents and questions with known answers. This times each step of the
built-in AI and checks its answers (add `old`, `k=5`, `pass=6` or `only=short` to compare; set
`GGML_DISABLE_VULKAN=1` to time the CPU):

```bat
build.cmd run -p sv-client --example ai_bench -- <search model.gguf> <chat model.gguf> bench
```

In the app, tap "Answered in … s" under an answer to see where its time went.

## Releasing

The workflow in `.github/workflows/release.yml` builds the installer on a GitHub Windows
runner (about 30-40 minutes) and publishes it as a Release.

1. Once, in the repository's **Settings → Secrets and variables → Actions**, add
   `SV_GOOGLE_CLIENT_ID` and `SV_GOOGLE_CLIENT_SECRET` (the two lines of `.sv_google`).
2. Raise `version` in the root `Cargo.toml`, commit, then tag and push:
   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```
3. When the run finishes, the installer is on the Releases page. **Actions → Release →
   Run workflow** builds without publishing; the installer is then attached to the run.

Locally, `build.cmd tauri build` makes the same installer in
`C:\svt\release\bundle\nsis\` (needs `cargo install tauri-cli --version "^2" --locked`).

## Known limits

- Two devices adding documents at the same moment can drop one index record (Drive has no
  compare-and-swap).
- The app needs `vulkan-1.dll`, which ships with GPU drivers.

## Contributing and contact

SecureVault AI is open source, and contributions are welcome.

- **Bugs and feature ideas:** [open an issue](https://github.com/Yashasvaddi/SECUREVAULT-AI/issues/new). Please don't attach private documents.
- **Code:** fork the repository and open a pull request. See [Build, run, test](#build-run-test) for the checks it should pass.
- **Security problems:** please email [yashas.vaddi12@gmail.com](mailto:yashas.vaddi12@gmail.com) instead of opening a public issue.
- **Anything else:** see the [contact page](https://securevaultai.yashasvaddi.me/contact.html) or [LinkedIn](https://www.linkedin.com/in/yashasvaddi/).

## License

[MIT](LICENSE). The AI models the app downloads at first use come with their own licenses: Qwen3 and nomic-embed-text (Apache-2.0), and, if the image vault is turned on, LAION CLIP ViT-B/32 (MIT).
