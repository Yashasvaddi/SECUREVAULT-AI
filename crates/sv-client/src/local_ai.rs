//! Built-in AI: llama.cpp in this process (the GPU through Vulkan, or Metal on a Mac, when
//! there is one; else the CPU).
//! The app ships without models; `download` fetches them once, pinned by size + SHA-256.
//!
//! Embeddings: nomic-embed-text v1.5 (Q8_0), on every device so vectors match across them.
//! Chat: Qwen3-4B-Instruct-2507 (Q4_K_M) on desktop; Qwen3-1.7B (Q4_0) on Android, where
//! memory is tight. All Apache-2.0.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use llama_cpp_2::context::LlamaContext;
use llama_cpp_2::context::params::{LlamaContextParams, LlamaPoolingType};
use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::llama_batch::LlamaBatch;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::{LlamaChatMessage, LlamaModel};
use llama_cpp_2::sampling::LlamaSampler;
use sha2::{Digest, Sha256};

use crate::{Error, NETWORK_ERROR, Result, err};

/// One downloadable model file, pinned to a repository commit, size and hash.
#[derive(Debug, Clone, Copy)]
pub struct ModelFile {
    pub label: &'static str,
    pub file: &'static str,
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
}

pub const EMBED: ModelFile = ModelFile {
    label: "nomic-embed-text v1.5",
    file: "nomic-embed-text-v1.5.Q8_0.gguf",
    url: "https://huggingface.co/nomic-ai/nomic-embed-text-v1.5-GGUF/resolve/0188c9bf409793f810680a5a431e7b899c46104c/nomic-embed-text-v1.5.Q8_0.gguf",
    size: 146_146_432,
    sha256: "3e24342164b3d94991ba9692fdc0dd08e3fd7362e0aacc396a9a5c54a544c3b7",
};

#[cfg(not(target_os = "android"))]
pub const CHAT: ModelFile = ModelFile {
    label: "Qwen3 4B Instruct",
    file: "Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    url: "https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/a06e946bb6b655725eafa393f4a9745d460374c9/Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    size: 2_497_281_120,
    sha256: "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597",
};

#[cfg(target_os = "android")]
pub const CHAT: ModelFile = PHONE_CHAT;

/// The Android chat model. Q4_0 because ARM processors read it about 1.4x faster than Q4_K_M, with
/// the same accuracy in `bench/` (also compiled on desktop so its pin is tested everywhere).
pub const PHONE_CHAT: ModelFile = ModelFile {
    label: "Qwen3 1.7B",
    file: "Qwen3-1.7B-Q4_0.gguf",
    url: "https://huggingface.co/unsloth/Qwen3-1.7B-GGUF/resolve/d7f544eead698dbd1f15126ef60b45a1e1933222/Qwen3-1.7B-Q4_0.gguf",
    size: 1_056_782_912,
    sha256: "c876f159707a4e4f70e045106c69db15bfc935a4981706fd4f65c6e7ea1e81c5",
};
/// What `PHONE_CHAT` was until version 0.1.9: deleted when its replacement is downloaded.
const OLD_PHONE_CHAT: &str = "Qwen3-1.7B-Q4_K_M.gguf";

/// The optional fast Android chat model: about 3x quicker than 1.7B, weaker answers.
pub const PHONE_FAST: ModelFile = ModelFile {
    label: "Qwen3 0.6B",
    file: "Qwen3-0.6B-Q4_K_M.gguf",
    url: "https://huggingface.co/unsloth/Qwen3-0.6B-GGUF/resolve/50968a4468ef4233ed78cd7c3de230dd1d61a56b/Qwen3-0.6B-Q4_K_M.gguf",
    size: 396_705_472,
    sha256: "ac2d97712095a558e31573f62f466a3f9d93990898b0ec79d7c974c1780d524a",
};

/// Optional image search: LAION CLIP ViT-B/32 (laion2B-s34B-b79K, MIT), split into an image and a
/// text half with fp16 weights by `tools/clip_models.py` and run with tract (pure Rust).
pub const CLIP_IMAGE: ModelFile = ModelFile {
    label: "LAION CLIP (images)",
    file: "laion-clip-vit-b32-image.onnx",
    url: "https://github.com/Yashasvaddi/SECUREVAULT-AI/releases/download/clip-models-1/laion-clip-vit-b32-image.onnx",
    size: 176_010_373,
    sha256: "ea633d2e1bff2bf647d5e4a04b5fce8a157e98e7caf4a6198fd5377d16d1ae6a",
};
pub const CLIP_TEXT: ModelFile = ModelFile {
    label: "LAION CLIP (search text)",
    file: "laion-clip-vit-b32-text.onnx",
    url: "https://github.com/Yashasvaddi/SECUREVAULT-AI/releases/download/clip-models-1/laion-clip-vit-b32-text.onnx",
    size: 127_220_659,
    sha256: "7eb929409af9c47468ae846400cce3f6c6e8a649f4735ff6f1c3a8b6d4f7c3ec",
};
pub const CLIP_TOKENIZER: ModelFile = ModelFile {
    label: "LAION CLIP (tokenizer)",
    file: "tokenizer.json",
    url: "https://huggingface.co/onnx-community/CLIP-ViT-B-32-laion2B-s34B-b79K-ONNX/resolve/de693d0c5a5b263ae94ece9bf751e0cda14305d8/tokenizer.json",
    size: 3_642_073,
    sha256: "6d9109cc838977f3ca94a379eec36aecc7c807e1785cd729660ca2fc0171fb35",
};
/// Everything image search downloads, once, when the user turns it on.
pub const CLIP: [ModelFile; 3] = [CLIP_IMAGE, CLIP_TEXT, CLIP_TOKENIZER];
/// Name stored in index records for image vectors.
pub const IMAGE_MODEL: &str = "laion-clip-vit-b32";

/// Name stored in index records for vectors made by `EMBED`.
pub const EMBED_MODEL: &str = "nomic-embed-text-v1.5";
/// Chat model name the UI sends for the built-in model (anything else is an Ollama model).
pub const BUILTIN: &str = "builtin";
/// Model name the UI sends for the faster, smaller built-in model (phones only).
pub const BUILTIN_FAST: &str = "builtin-fast";

/// The built-in chat models on this device, by the name the UI sends; the first is the default.
#[cfg(not(target_os = "android"))]
pub const CHAT_MODELS: &[(&str, ModelFile)] = &[(BUILTIN, CHAT)];
#[cfg(target_os = "android")]
pub const CHAT_MODELS: &[(&str, ModelFile)] = &[(BUILTIN, PHONE_CHAT), (BUILTIN_FAST, PHONE_FAST)];

/// The built-in chat model for a UI model name ("" means the default); `None` for Ollama names.
pub fn chat_model(name: &str) -> Option<ModelFile> {
    let name = if name.is_empty() { BUILTIN } else { name };
    CHAT_MODELS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, m)| *m)
}

const EMBED_CTX: u32 = 2048;
// The longest prompt + answer allowed. Each question only gets as much context as it needs.
const CHAT_CTX: u32 = if cfg!(target_os = "android") {
    4096
} else {
    8192
};
const MAX_ANSWER: usize = 1024;
/// Prompt tokens read between two progress reports; also how soon Stop is noticed.
const READ_STEP: usize = 512;

/// What a running `chat` is doing, for the UI.
pub enum Step<'a> {
    /// Loading the model into memory.
    Loading,
    /// Prompt tokens read so far, of how many.
    Reading(usize, usize),
    /// The answer so far.
    Text(&'a str),
}

/// Where one question's time went, in milliseconds. Numbers only: never any text.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Timing {
    /// Waiting for the chat model to load; about 0 when it was already in memory.
    pub load_ms: f64,
    /// Embedding the question (includes loading the search model, if it was not in memory).
    pub embed_ms: f64,
    pub search_ms: f64,
    pub prompt_ms: f64,
    pub context_ms: f64,
    pub prompt_tokens: usize,
    pub read_ms: f64,
    /// From the question to the first answer token.
    pub first_token_ms: f64,
    pub answer_tokens: usize,
    pub write_ms: f64,
    pub tokens_per_s: f64,
    pub total_ms: f64,
    /// The most memory this process has ever used (Android and Linux only).
    pub peak_mb: Option<u64>,
    /// Phones: which CPU library ran, on which cores, and how fast those ran at the end.
    pub cpu: String,
}

pub(crate) fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// `VmHWM` from /proc, where there is one.
pub fn peak_mb() -> Option<u64> {
    let s = fs::read_to_string("/proc/self/status").ok()?;
    let kb = s.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
    kb.trim()
        .trim_end_matches(" kB")
        .parse::<u64>()
        .ok()
        .map(|k| k / 1024)
}

pub fn path(dir: &Path, m: &ModelFile) -> PathBuf {
    dir.join(m.file)
}

/// Downloaded and verified (verification happens before the final rename).
pub fn ready(dir: &Path, m: &ModelFile) -> bool {
    fs::metadata(path(dir, m)).is_ok_and(|md| md.len() == m.size)
}

/// Download `m` into `dir`, resuming a partial `.part` file. `progress(done, total)`.
/// A lost connection is picked up again where it stopped: Android cuts an app's network while
/// another app is in front. Gives up after three minutes in which nothing arrived.
pub fn download(dir: &Path, m: &ModelFile, progress: &dyn Fn(u64, u64)) -> Result<PathBuf> {
    if m.file == PHONE_CHAT.file {
        // over 1 GB that nothing uses any more; make room first
        let _ = fs::remove_file(dir.join(OLD_PHONE_CHAT));
        let _ = fs::remove_file(dir.join(format!("{OLD_PHONE_CHAT}.part")));
    }
    let part = dir.join(format!("{}.part", m.file));
    let have = || fs::metadata(&part).map_or(0, |md| md.len());
    let (mut last, mut since) = (have(), Instant::now());
    loop {
        match fetch(dir, m, progress) {
            Err(e) if e.0.starts_with(NETWORK_ERROR) => {
                if have() > last {
                    (last, since) = (have(), Instant::now());
                }
                if since.elapsed() > Duration::from_secs(180) {
                    return err(
                        "the model download lost its internet connection: press Download again to continue where it stopped",
                    );
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            r => return r,
        }
    }
}

/// One connection's worth of `download`.
fn fetch(dir: &Path, m: &ModelFile, progress: &dyn Fn(u64, u64)) -> Result<PathBuf> {
    let dest = path(dir, m);
    if ready(dir, m) {
        return Ok(dest);
    }
    fs::create_dir_all(dir)?;
    let part = dir.join(format!("{}.part", m.file));
    let mut have = fs::metadata(&part).map_or(0, |md| md.len());
    if have > m.size {
        fs::remove_file(&part)?;
        have = 0;
    }
    if have < m.size {
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_body(None)
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut req = agent.get(m.url);
        if have > 0 {
            req = req.header("Range", format!("bytes={have}-"));
        }
        let mut resp = req.call()?;
        let mut out = match resp.status().as_u16() {
            206 => OpenOptions::new().append(true).open(&part)?,
            200 => {
                have = 0;
                File::create(&part)?
            }
            s => {
                return err(format!(
                    "model download failed: the server answered HTTP {s}"
                ));
            }
        };
        let mut body = resp.body_mut().as_reader();
        let mut buf = vec![0u8; 1 << 20];
        let mut last = u64::MAX;
        loop {
            let n = body
                .read(&mut buf)
                .map_err(|e| Error(format!("{NETWORK_ERROR}{e}")))?;
            if n == 0 {
                break;
            }
            have += n as u64;
            if have > m.size {
                drop(out);
                fs::remove_file(&part)?;
                return err("model download is larger than expected: try again");
            }
            out.write_all(&buf[..n])?;
            let mb = have >> 20;
            if mb != last {
                last = mb;
                progress(have, m.size);
            }
        }
        out.sync_all()?;
        if have != m.size {
            return err(format!("{NETWORK_ERROR}the model download was interrupted"));
        }
    }
    if !sha256_matches(&part, m.sha256)? {
        fs::remove_file(&part)?;
        return err(format!(
            "{} failed its checksum and was deleted: try again",
            m.label
        ));
    }
    fs::rename(&part, &dest)?;
    Ok(dest)
}

fn sha256_matches(file: &Path, want: &str) -> Result<bool> {
    let mut f = File::open(file)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(got == want)
}

// ---------------------------------------------------------------- inference

fn backend() -> Result<&'static LlamaBackend> {
    static B: OnceLock<std::result::Result<LlamaBackend, String>> = OnceLock::new();
    B.get_or_init(|| {
        #[cfg(target_os = "android")]
        llama_cpp_2::llama_backend::load_backends_from_path(&native_libs()?);
        LlamaBackend::init()
            .map(|mut b| {
                b.void_logs();
                b
            })
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|e| Error(format!("local AI failed to start: {e}")))
}

/// Where Android unpacked the app's libraries: the folder llama.cpp itself was loaded from.
/// llama.cpp picks the fastest CPU library there that this phone can run.
#[cfg(target_os = "android")]
fn native_libs() -> std::result::Result<PathBuf, String> {
    let maps = fs::read_to_string("/proc/self/maps").map_err(|e| e.to_string())?;
    maps.lines()
        .filter_map(|l| l.split_whitespace().last())
        .find_map(|f| f.strip_suffix("/libggml-base.so"))
        .map(PathBuf::from)
        .ok_or_else(|| "llama.cpp's libraries are not unpacked".into())
}

/// Loaded models, and whether each runs on the GPU. They stay in memory for the life of the
/// process (loading takes seconds).
type Cache = HashMap<PathBuf, (Arc<LlamaModel>, bool)>;

fn cache() -> Result<std::sync::MutexGuard<'static, Cache>> {
    static M: OnceLock<Mutex<Cache>> = OnceLock::new();
    M.get_or_init(Mutex::default)
        .lock()
        .map_err(|_| Error("internal error: model cache lock poisoned".into()))
}

fn load(file: &Path, gpu: bool) -> Result<Arc<LlamaModel>> {
    if !file.is_file() {
        return err("local AI is not set up yet: download the AI models first");
    }
    // gpu: all layers on the GPU when Vulkan finds one; llama.cpp keeps them on the CPU otherwise.
    let params = LlamaModelParams::default().with_n_gpu_layers(if gpu { 999 } else { 0 });
    let m = LlamaModel::load_from_file(backend()?, file, &params)
        .map_err(|e| Error(format!("could not load {}: {e}", file.display())))?;
    Ok(Arc::new(m))
}

/// The cached model for `file` (GPU first) and whether it is on the GPU.
fn model(file: &Path) -> Result<(Arc<LlamaModel>, bool)> {
    let mut cache = cache()?;
    if let Some(m) = cache.get(file) {
        return Ok(m.clone());
    }
    let m = (load(file, true)?, true);
    cache.insert(file.to_path_buf(), m.clone());
    Ok(m)
}

/// Drop the built-in chat models from memory (and the GPU), e.g. when answers move to Ollama:
/// both on one GPU spill into shared memory and slow each other down. The search model stays.
/// A question already running keeps its own reference and finishes.
pub fn unload_chat(dir: &Path) -> Result<()> {
    let mut cache = cache()?;
    for (_, m) in CHAT_MODELS {
        cache.remove(&path(dir, m));
    }
    Ok(())
}

/// Give back a resting phone's memory: drop the chat models no question is using.
pub fn rest(dir: &Path) -> Result<()> {
    let mut cache = cache()?;
    for (_, m) in CHAT_MODELS {
        let file = path(dir, m);
        if cache
            .get(&file)
            .is_some_and(|m| Arc::strong_count(&m.0) == 1)
        {
            cache.remove(&file);
        }
    }
    Ok(())
}

/// The GPU could not start `file` (too little video memory, or a broken Vulkan driver):
/// drop the GPU copy and use a CPU-only copy from now on.
fn cpu_model(file: &Path) -> Result<Arc<LlamaModel>> {
    let mut cache = cache()?;
    cache.remove(file);
    let m = load(file, false)?;
    cache.insert(file.to_path_buf(), (m.clone(), false));
    Ok(m)
}

/// A context on `gpu`'s model, or, when the GPU cannot make one, on a CPU copy held in `cpu`.
fn context<'a>(
    file: &Path,
    (gpu, on_gpu): &'a (Arc<LlamaModel>, bool),
    cpu: &'a mut Option<Arc<LlamaModel>>,
    params: LlamaContextParams,
) -> Result<(&'a LlamaModel, LlamaContext<'a>)> {
    match gpu.new_context(backend()?, params.clone()) {
        Ok(ctx) => Ok((gpu, ctx)),
        Err(e) if !*on_gpu => Err(ai_err(e)),
        Err(_) => {
            let m: &'a LlamaModel = cpu.insert(cpu_model(file)?);
            // shortcut: no sign in the UI that the slower CPU is in use; add one if users ask.
            Ok((m, m.new_context(backend()?, params).map_err(ai_err)?))
        }
    }
}

/// The numbers of a phone's fast cores, given each core's top speed: all but the slowest kind.
/// Empty when there are fewer than llama.cpp's 4 threads, or only one kind.
#[cfg(any(test, target_os = "android"))]
fn fast_cores(top_khz: &[u64]) -> Vec<usize> {
    let slowest = top_khz.iter().min().copied().unwrap_or(0);
    let fast: Vec<usize> = (0..top_khz.len())
        .filter(|&i| top_khz[i] > slowest)
        .collect();
    if fast.len() < 4 { Vec::new() } else { fast }
}

/// While this lives, the thread that made it runs on the phone's fast cores only, and so do the
/// threads llama.cpp starts from it. llama.cpp starts new ones for every token, Android tends to
/// put new threads on slow cores, and each step waits for its slowest thread.
#[cfg(target_os = "android")]
struct OnFastCores(Option<rustix::thread::CpuSet>);

#[cfg(target_os = "android")]
impl OnFastCores {
    fn new() -> Self {
        use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
        let top: Vec<u64> = (0..CpuSet::MAX_CPU)
            .map_while(|i| core_khz(i, "cpuinfo_max_freq"))
            .collect();
        let fast = fast_cores(&top);
        let Ok(before) = sched_getaffinity(None) else {
            return Self(None);
        };
        let mut set = CpuSet::new();
        fast.iter().for_each(|&i| set.set(i));
        // Not allowed, or nothing to choose: carry on wherever Android puts the threads.
        let pinned = !fast.is_empty() && sched_setaffinity(None, &set).is_ok();
        Self(pinned.then_some(before))
    }
}

#[cfg(target_os = "android")]
impl Drop for OnFastCores {
    fn drop(&mut self) {
        if let Some(before) = &self.0 {
            let _ = rustix::thread::sched_setaffinity(None, before);
        }
    }
}

#[cfg(target_os = "android")]
fn core_khz(core: usize, what: &str) -> Option<u64> {
    let f = format!("/sys/devices/system/cpu/cpu{core}/cpufreq/{what}");
    fs::read_to_string(f).ok()?.trim().parse().ok()
}

/// For the timing panel: "armv8.6_1 on cores 4 (2.71 GHz), 5 (2.40 GHz)".
#[cfg(target_os = "android")]
fn cpu_used() -> String {
    let maps = fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let lib = maps
        .lines()
        .find_map(|l| l.split_once("/libggml-cpu-")?.1.strip_suffix(".so"))
        .unwrap_or("?")
        .trim_start_matches("android_");
    let Ok(set) = rustix::thread::sched_getaffinity(None) else {
        return lib.into();
    };
    let cores: Vec<String> = (0..rustix::thread::CpuSet::MAX_CPU)
        .filter(|&i| set.is_set(i))
        .map(|i| match core_khz(i, "scaling_cur_freq") {
            Some(k) => format!("{i} ({:.2} GHz)", k as f64 / 1e6),
            None => i.to_string(),
        })
        .collect();
    format!("{lib} on cores {}", cores.join(", "))
}

fn ai_err(e: impl std::fmt::Display) -> Error {
    Error(format!("local AI error: {e}"))
}

/// Embed each text (with nomic's task `prefix`), L2-normalised.
pub fn embed(file: &Path, prefix: &str, texts: &[String]) -> Result<Vec<Vec<f32>>> {
    #[cfg(target_os = "android")]
    let _fast = OnFastCores::new();
    let gpu = model(file)?;
    let mut cpu = None;
    let toks: Vec<_> = texts
        .iter()
        .map(|t| {
            let text = format!("{prefix}{t}");
            let mut toks = gpu.0.vocab().tokenize(text.as_bytes(), true, false);
            toks.truncate(EMBED_CTX as usize);
            toks
        })
        .collect();
    // room for the longest text only: a full-size context costs memory and time on phones
    let room = toks.iter().map(Vec::len).max().unwrap_or(0).max(1) as u32;
    let params = LlamaContextParams::default()
        .with_n_ctx(NonZeroU32::new(room))
        .with_n_batch(room)
        .with_n_ubatch(room)
        .with_embeddings(true)
        .with_pooling_type(LlamaPoolingType::Mean);
    let (_, mut ctx) = context(file, &gpu, &mut cpu, params)?;
    let mut out = Vec::with_capacity(texts.len());
    for toks in toks {
        let mut batch = LlamaBatch::new(toks.len(), 1);
        batch.add_sequence(&toks, 0, false).map_err(ai_err)?;
        ctx.clear_kv_cache();
        ctx.decode(&mut batch).map_err(ai_err)?;
        let v = ctx.embeddings_seq_ith(0).map_err(ai_err)?;
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
        out.push(v.iter().map(|x| x / norm).collect());
    }
    Ok(out)
}

/// One chat turn with the model's own chat template; returns the answer and its timing.
/// `step` hears about progress and returns false to stop early (the answer so far is returned).
pub fn chat(
    file: &Path,
    system: &str,
    user: &str,
    step: &mut dyn FnMut(Step) -> bool,
) -> Result<(String, Timing)> {
    let start = Instant::now();
    let mut t = Timing::default();
    #[cfg(target_os = "android")]
    let _fast = OnFastCores::new();
    step(Step::Loading);
    let gpu = model(file)?;
    t.load_ms = ms(start);

    let vocab = gpu.0.vocab();
    let toks = vocab.tokenize(chat_prompt(&gpu.0, system, user)?.as_bytes(), false, true);
    if toks.len() + MAX_ANSWER > CHAT_CTX as usize {
        return err("the question and its context are too long for the local model");
    }
    let at = Instant::now();
    let mut cpu = None;
    let params = LlamaContextParams::default()
        .with_n_ctx(NonZeroU32::new((toks.len() + MAX_ANSWER) as u32))
        .with_no_perf(false);
    let (_, mut ctx) = context(file, &gpu, &mut cpu, params)?;
    t.context_ms = ms(at);
    t.prompt_tokens = toks.len();

    // the prompt, in pieces; logits only for its last token
    let mut batch = LlamaBatch::new(READ_STEP, 1);
    let mut pos = 0i32;
    for piece in toks.chunks(READ_STEP) {
        if !step(Step::Reading(pos as usize, toks.len())) {
            return Ok((String::new(), t));
        }
        batch.clear();
        for (i, tok) in piece.iter().enumerate() {
            let last = pos as usize + i + 1 == toks.len();
            batch
                .add(*tok, pos + i as i32, &[0], last)
                .map_err(ai_err)?;
        }
        ctx.decode(&mut batch).map_err(ai_err)?;
        pos += piece.len() as i32;
    }

    let mut sampler = LlamaSampler::chain_simple([
        LlamaSampler::top_k(40),
        LlamaSampler::temp(0.1),
        LlamaSampler::dist(1234),
    ]);
    let mut bytes = Vec::new();
    for n in 0..MAX_ANSWER {
        let tok = sampler.sample(&ctx, batch.n_tokens() - 1);
        if n == 0 {
            t.first_token_ms = ms(start);
        }
        if vocab.is_eog(tok) {
            break;
        }
        bytes.extend(vocab.token_to_piece(tok, false, None));
        t.answer_tokens += 1;
        let text = String::from_utf8_lossy(&bytes);
        // a character may still be missing its last bytes
        let text = strip_think(text.trim_end_matches('\u{FFFD}'));
        if !text.starts_with("<think>") && !step(Step::Text(text)) {
            break;
        }
        batch.clear();
        batch.add(tok, pos, &[0], true).map_err(ai_err)?;
        pos += 1;
        ctx.decode(&mut batch).map_err(ai_err)?;
    }
    #[cfg(target_os = "android")]
    {
        t.cpu = cpu_used();
    }
    let perf = ctx.timings();
    t.read_ms = perf.t_p_eval_ms();
    t.write_ms = perf.t_eval_ms();
    t.tokens_per_s = f64::from(perf.n_eval()) * 1e3 / perf.t_eval_ms().max(1e-3);
    t.total_ms = ms(start);
    let text = strip_think(&String::from_utf8_lossy(&bytes)).to_string();
    Ok((text, t))
}

/// The full prompt text. A model that can think out loud (Qwen3 1.7B and 0.6B; its template has
/// the switch) gets the empty thought its own template writes when thinking is off.
fn chat_prompt(model: &LlamaModel, system: &str, user: &str) -> Result<String> {
    let tmpl = model.chat_template(None).map_err(ai_err)?;
    let msgs = [
        LlamaChatMessage::new("system".into(), system.into()).map_err(ai_err)?,
        LlamaChatMessage::new("user".into(), user.into()).map_err(ai_err)?,
    ];
    let mut prompt = model
        .apply_chat_template(&tmpl, &msgs, true)
        .map_err(ai_err)?;
    if tmpl.to_str().is_ok_and(|t| t.contains("enable_thinking")) {
        prompt.push_str("<think>\n\n</think>\n\n");
    }
    Ok(prompt)
}

/// Load `file` and run one small decode, so the first real question does not wait for the
/// model to be read from disk and for the GPU to set up (the slow part of a first answer).
pub fn warm(file: &Path, embedding: bool) -> Result<()> {
    if embedding {
        return embed(file, "search_query: ", &["warm up".to_string()]).map(|_| ());
    }
    let gpu = model(file)?;
    let mut cpu = None;
    let params = LlamaContextParams::default().with_n_ctx(NonZeroU32::new(256));
    let (model, mut ctx) = context(file, &gpu, &mut cpu, params)?;
    let toks = model.vocab().tokenize(b"Hello", false, true);
    let mut batch = LlamaBatch::new(toks.len().max(1), 1);
    batch.add_sequence(&toks, 0, false).map_err(ai_err)?;
    ctx.decode(&mut batch).map_err(ai_err)?;
    Ok(())
}

/// The answer without a leading `<think>…</think>` block (empty when thinking is off).
fn strip_think(answer: &str) -> &str {
    let a = answer.trim_start();
    match a
        .strip_prefix("<think>")
        .and_then(|r| r.split_once("</think>"))
    {
        Some((_, rest)) => rest.trim(),
        None => a.trim(),
    }
}

// ---------------------------------------------------------------- images

const PX: u32 = 224;
// CLIPImageProcessor settings: shortest side to 224 (bicubic), centre crop 224×224, then these.
const MEAN: [f32; 3] = [0.481_454_66, 0.457_827_5, 0.408_210_73];
const STD: [f32; 3] = [0.268_629_54, 0.261_302_6, 0.275_777_1];
const THUMB: u32 = 320;
/// CLIP's text length; queries are padded with the end token (`tools/clip_models.py` fixes it).
const TOKENS: usize = 77;
const END: i64 = 49407;

/// Decode a JPEG, PNG, WebP, GIF or BMP, upright (phone photos carry an EXIF rotation).
pub fn decode_image(data: &[u8]) -> Result<image::DynamicImage> {
    use image::ImageDecoder;
    let bad = |_| Error("not a readable image (JPEG, PNG, WebP, GIF or BMP)".into());
    let mut dec = image::ImageReader::new(std::io::Cursor::new(data))
        .with_guessed_format()?
        .into_decoder()
        .map_err(bad)?;
    let turn = dec
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = image::DynamicImage::from_decoder(dec).map_err(bad)?;
    img.apply_orientation(turn);
    Ok(img)
}

/// A small JPEG for the gallery (kept inside the encrypted index record).
pub fn thumbnail(img: &image::DynamicImage) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80)
        .encode_image(&img.thumbnail(THUMB, THUMB).to_rgb8())
        .map_err(|e| Error(format!("could not make a thumbnail: {e}")))?;
    Ok(out)
}

type Plan = tract_onnx::prelude::TypedRunnableModel;

/// The loaded CLIP halves, kept for the life of the process like the llama.cpp models.
fn plan(file: &Path) -> Result<Arc<Plan>> {
    use tract_onnx::prelude::*;
    static M: OnceLock<Mutex<HashMap<PathBuf, Arc<Plan>>>> = OnceLock::new();
    let mut m = M
        .get_or_init(Mutex::default)
        .lock()
        .map_err(|_| Error("internal error: image model lock poisoned".into()))?;
    if let Some(p) = m.get(file) {
        return Ok(p.clone());
    }
    if !file.is_file() {
        return err("image search is not set up yet: turn it on in Images");
    }
    let mut g = tract_onnx::onnx().model_for_path(file).map_err(ai_err)?;
    if file.ends_with(CLIP_TEXT.file) {
        for i in 0..2 {
            g = g
                .with_input_fact(i, i64::fact([1, TOKENS]).into())
                .map_err(ai_err)?;
        }
    }
    let p = g
        .into_optimized()
        .and_then(|g| g.into_runnable())
        .map_err(|e| Error(format!("could not load the image model: {e}")))?;
    m.insert(file.to_path_buf(), p.clone());
    Ok(p)
}

fn run(
    file: &Path,
    inputs: tract_onnx::prelude::TVec<tract_onnx::prelude::TValue>,
) -> Result<Vec<f32>> {
    let out = plan(file)?.run(inputs).map_err(ai_err)?;
    let v = out[0].to_plain_array_view::<f32>().map_err(ai_err)?;
    Ok(unit(v.iter().copied().collect()))
}

/// The image's CLIP vector (512 numbers), L2-normalised. `dir` holds the `CLIP` files.
pub fn embed_image(dir: &Path, img: &image::DynamicImage) -> Result<Vec<f32>> {
    use tract_onnx::prelude::*;
    let img = img.to_rgb8();
    let (w, h) = img.dimensions();
    let s = PX as f32 / w.min(h).max(1) as f32;
    let (nw, nh) = (
        ((w as f32 * s).round() as u32).max(PX),
        ((h as f32 * s).round() as u32).max(PX),
    );
    let r = image::imageops::resize(&img, nw, nh, image::imageops::FilterType::CatmullRom);
    let c = image::imageops::crop_imm(&r, (nw - PX) / 2, (nh - PX) / 2, PX, PX).to_image();
    let n = (PX * PX) as usize;
    let mut px = vec![0f32; 3 * n];
    for (x, y, p) in c.enumerate_pixels() {
        for k in 0..3 {
            px[k * n + (y * PX + x) as usize] = (f32::from(p[k]) / 255.0 - MEAN[k]) / STD[k];
        }
    }
    let input = tract_ndarray::Array4::from_shape_vec((1, 3, PX as usize, PX as usize), px)
        .map_err(ai_err)?
        .into_tensor();
    run(&path(dir, &CLIP_IMAGE), tvec!(input.into()))
}

/// A search text's CLIP vector, comparable with `embed_image`'s.
pub fn embed_image_query(dir: &Path, text: &str) -> Result<Vec<f32>> {
    use tract_onnx::prelude::*;
    static T: OnceLock<std::result::Result<tokenizers::Tokenizer, String>> = OnceLock::new();
    let file = path(dir, &CLIP_TOKENIZER);
    if !ready(dir, &CLIP_TOKENIZER) {
        return err("image search is not set up yet: turn it on in Images");
    }
    let tok = T
        .get_or_init(|| tokenizers::Tokenizer::from_file(&file).map_err(|e| e.to_string()))
        .as_ref()
        .map_err(ai_err)?;
    let enc = tok.encode(text, true).map_err(ai_err)?;
    let mut ids: Vec<i64> = enc.get_ids().iter().map(|&i| i64::from(i)).collect();
    if ids.len() > TOKENS {
        ids.truncate(TOKENS - 1); // long queries: keep the start, end it properly
        ids.push(END);
    }
    let real = ids.len();
    ids.resize(TOKENS, END);
    let ids = tract_ndarray::Array2::from_shape_vec((1, TOKENS), ids).map_err(ai_err)?;
    let mask = tract_ndarray::Array2::from_shape_fn((1, TOKENS), |(_, j)| i64::from(j < real));
    run(
        &path(dir, &CLIP_TEXT),
        tvec!(ids.into_tensor().into(), mask.into_tensor().into()),
    )
}

fn unit(v: Vec<f32>) -> Vec<f32> {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
    v.into_iter().map(|x| x / norm).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images_decode_and_thumbnail() {
        let mut png = Vec::new();
        image::RgbImage::from_pixel(800, 400, image::Rgb([200, 30, 30]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let img = decode_image(&png).unwrap();
        let t = decode_image(&thumbnail(&img).unwrap()).unwrap();
        assert_eq!((t.width(), t.height()), (320, 160));
        assert!(decode_image(b"not an image").is_err());
    }

    /// Needs the image-search files: `SV_MODELS=<models dir> cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn clip_finds_the_right_picture() {
        let dir = PathBuf::from(std::env::var("SV_MODELS").expect("SV_MODELS"));
        let solid = |c| {
            image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(300, 200, image::Rgb(c)))
        };
        let (red, blue) = (
            embed_image(&dir, &solid([220, 20, 20])).unwrap(),
            embed_image(&dir, &solid([20, 20, 220])).unwrap(),
        );
        assert_eq!(red.len(), 512);
        let q = embed_image_query(&dir, "a plain red square").unwrap();
        let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>();
        assert!(dot(&q, &red) > dot(&q, &blue));
        let long = "word ".repeat(200);
        assert_eq!(embed_image_query(&dir, &long).unwrap().len(), 512);
    }

    #[test]
    fn checksum_and_ready() {
        let dir = std::env::temp_dir().join(format!("sv-ai-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x");
        fs::write(&f, b"abc").unwrap();
        // SHA-256("abc")
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(sha256_matches(&f, abc).unwrap());
        assert!(!sha256_matches(&f, &"0".repeat(64)).unwrap());
        let m = ModelFile {
            file: "x",
            size: 3,
            ..EMBED
        };
        assert!(ready(&dir, &m));
        assert!(!ready(&dir, &ModelFile { size: 4, ..m }));
        // already present: no network
        assert_eq!(download(&dir, &m, &|_, _| ()).unwrap(), f);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn download_resumes_after_a_lost_connection() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/m", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for reply in [
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na", // cut off after 1 of 3 bytes
                "HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\n\r\nbc",
            ] {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0; 2048];
                let n = s.read(&mut buf).unwrap();
                let resumed = String::from_utf8_lossy(&buf[..n])
                    .to_lowercase()
                    .contains("range: bytes=1-");
                assert_eq!(resumed, reply.contains("206"));
                s.write_all(reply.as_bytes()).unwrap();
            }
        });
        let dir = std::env::temp_dir().join(format!("sv-dl-{}", std::process::id()));
        let m = ModelFile {
            file: "m",
            url: Box::leak(url.into_boxed_str()),
            size: 3,
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ..EMBED
        };
        assert_eq!(
            fs::read(download(&dir, &m, &|_, _| ()).unwrap()).unwrap(),
            b"abc"
        );
        server.join().unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chat_model_names() {
        assert_eq!(chat_model("").map(|m| m.file), Some(CHAT.file));
        assert_eq!(chat_model(BUILTIN).map(|m| m.file), Some(CHAT.file));
        assert!(chat_model("qwen3:4b").is_none()); // an Ollama model
        assert_eq!(
            chat_model(BUILTIN_FAST).is_some(),
            cfg!(target_os = "android")
        );
    }

    #[test]
    fn fast_cores_are_found() {
        let k = |v: &[u64]| v.iter().map(|g| g * 100_000).collect::<Vec<_>>();
        // Snapdragon 7s Gen 4: 4 slow, 3 fast, 1 faster
        assert_eq!(
            fast_cores(&k(&[18, 18, 18, 18, 24, 24, 24, 27])),
            [4, 5, 6, 7]
        );
        assert!(fast_cores(&k(&[20, 20, 20, 20, 20, 20, 24, 24])).is_empty()); // only 2 fast
        assert!(fast_cores(&k(&[20; 8])).is_empty()); // all the same
        assert!(fast_cores(&[]).is_empty()); // not readable
    }

    #[test]
    fn think_blocks_are_removed() {
        assert_eq!(strip_think("<think>\n\n</think>\n\nAt 7 pm."), "At 7 pm.");
        assert_eq!(strip_think("  <think>hmm</think>Yes"), "Yes");
        assert_eq!(strip_think("No think here.\n"), "No think here.");
        assert_eq!(strip_think("<think>never closed"), "<think>never closed");
    }

    #[test]
    fn pins_look_right() {
        let ours = "https://github.com/Yashasvaddi/SECUREVAULT-AI/releases/download/";
        for m in [EMBED, CHAT, PHONE_CHAT, PHONE_FAST].iter().chain(&CLIP) {
            assert_eq!(m.sha256.len(), 64);
            assert!(m.url.ends_with(m.file));
            assert!(m.url.starts_with("https://huggingface.co/") || m.url.starts_with(ours));
        }
    }
}
