//! Local RAG salvaged from the old MPR6 code (`final_try/js/rag.js`, `embedding.js`):
//! 300-word chunks with 50-word overlap, cosine top-5, the same grounded prompt.
//! Embeddings and chat come from the built-in model (`local_ai`) or a loopback-only Ollama.

use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::{Result, err, is_loopback, split_origin};

pub const CHUNK_WORDS: usize = 300;
pub const CHUNK_OVERLAP: usize = 50;
/// Excerpts per question.
pub const TOP_K: usize = 5;
/// Length of the passages that `closest_passages` chooses from.
const PASSAGE_WORDS: usize = 60;
/// Phones read only 70 to 100 tokens a second, so they send only this many passages of those
/// excerpts: in `bench/` eight answer 46 of 47 questions, as well as whole excerpts; six, 44.
pub const PASSAGES: Option<usize> = if cfg!(target_os = "android") {
    Some(8)
} else {
    None
};
pub const EMBED_MODEL: &str = "nomic-embed-text";
pub const DEFAULT_CHAT_MODEL: &str = "gemma3:4b";
pub const DEFAULT_OLLAMA: &str = "http://127.0.0.1:11434";
/// How long Ollama keeps the chat model loaded after a question (its default is 5 minutes,
/// after which the next answer waits 10-30 s for a reload).
pub const KEEP_ALIVE: &str = "30m";
/// The phone's small model tends to stop at the first thing that fits, so it is told not to.
pub(crate) const SYSTEM_PROMPT: &str = if cfg!(target_os = "android") {
    "You are a helpful assistant. Answer ONLY using the provided context. If not found, say 'Not found in document'. If several things in the context answer the question, name every one of them."
} else {
    "You are a helpful assistant. Answer ONLY using the provided context. If not found, say 'Not found in document'."
};

/// Split text into overlapping word windows.
pub fn chunk(text: &str) -> Vec<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start < words.len() {
        let end = (start + CHUNK_WORDS).min(words.len());
        out.push(words[start..end].join(" "));
        if end == words.len() {
            break;
        }
        start += CHUNK_WORDS - CHUNK_OVERLAP;
    }
    out
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0f32, 0f32, 0f32);
    for (x, y) in a.iter().zip(b) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na == 0.0 || nb == 0.0 {
        0.0
    } else {
        dot / (na.sqrt() * nb.sqrt())
    }
}

/// Indices of the `k` highest-scoring vectors, best first.
pub fn top_k<'a>(
    query: &[f32],
    vecs: impl Iterator<Item = &'a [f32]>,
    k: usize,
) -> Vec<(usize, f32)> {
    let mut scored: Vec<(usize, f32)> = vecs
        .enumerate()
        .map(|(i, v)| (i, cosine(query, v)))
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    scored.truncate(k);
    scored
}

/// The excerpts for the prompt, best first. Neighbouring chunks of one document share
/// `CHUNK_OVERLAP` words: they are joined, so the model does not read those words twice.
/// `hits` are indices into `chunks` (document, text), which keeps each document's chunks in order.
pub fn excerpts<D: PartialEq>(
    hits: &[usize],
    chunks: impl Fn(usize) -> (D, String),
) -> Vec<String> {
    let mut left = hits.to_vec();
    let mut out = Vec::new();
    while !left.is_empty() {
        let mut first = left[0];
        while first > 0 && left.contains(&(first - 1)) && chunks(first - 1).0 == chunks(first).0 {
            first -= 1;
        }
        let (doc, mut text) = chunks(first);
        left.retain(|&i| i != first);
        let mut next = first + 1;
        while left.contains(&next) {
            let (d, t) = chunks(next);
            if d != doc {
                break;
            }
            let words: Vec<&str> = t.split(' ').collect();
            let shared = words[..CHUNK_OVERLAP.min(words.len())].join(" ");
            match text.ends_with(&shared) {
                true => text.push_str(&t[shared.len()..]),
                false => text = format!("{text}\n\n{t}"),
            }
            left.retain(|&i| i != next);
            next += 1;
        }
        out.push(text);
    }
    out
}

/// Split text into passages of whole sentences, about `PASSAGE_WORDS` words each (a sentence
/// that long, or a list without full stops, is cut there).
fn passages(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for w in text.split_whitespace() {
        cur.push(w);
        let end = w.ends_with(['.', '!', '?', ':']) && cur.len() >= PASSAGE_WORDS / 2;
        if end || cur.len() >= PASSAGE_WORDS {
            out.push(cur.join(" "));
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.join(" "));
    }
    out
}

/// A chunk's passages. The words it shares with the chunk before it are split on their own, so
/// `closest_passages` can leave them out. Their vectors are stored in the index: after changing
/// how text is split, `vault.rs` must stop using the stored ones.
pub fn chunk_passages(text: &str) -> Vec<String> {
    let (shared, rest) = split_shared(text);
    let mut out = passages(&shared);
    out.extend(passages(&rest));
    out
}

fn split_shared(chunk: &str) -> (String, String) {
    let words: Vec<&str> = chunk.split_whitespace().collect();
    let (a, b) = words.split_at(CHUNK_OVERLAP.min(words.len()));
    (a.join(" "), b.join(" "))
}

/// The `keep` passages of the chunks `hits` closest to the question `q`, in reading order;
/// passages that follow each other are joined. `chunk` gives a chunk's document, its text and
/// the vectors of its `chunk_passages`.
pub fn closest_passages<'a, D: PartialEq>(
    q: &[f32],
    hits: &[usize],
    keep: usize,
    chunk: impl Fn(usize) -> (D, &'a str, &'a [Vec<f32>]),
) -> Vec<String> {
    let mut hits = hits.to_vec();
    hits.sort_unstable();
    // each passage, its vector, and whether it carries on from the one before it
    let mut all: Vec<(String, &[f32], bool)> = Vec::new();
    for (n, &i) in hits.iter().enumerate() {
        let (doc, text, vecs) = chunk(i);
        let follows = n > 0 && hits[n - 1] + 1 == i && chunk(i - 1).0 == doc;
        let skip = match follows {
            true => passages(&split_shared(text).0).len(),
            false => 0,
        };
        let ps = chunk_passages(text).into_iter().zip(vecs);
        for (j, (p, v)) in ps.enumerate().skip(skip) {
            all.push((p, v, j > skip || follows));
        }
    }
    let mut best: Vec<usize> = top_k(q, all.iter().map(|p| p.1), keep)
        .into_iter()
        .map(|h| h.0)
        .collect();
    best.sort_unstable();
    let mut out: Vec<String> = Vec::new();
    let mut last = None;
    for i in best {
        match out.last_mut() {
            Some(o) if all[i].2 && last == Some(i - 1) => {
                o.push(' ');
                o.push_str(&all[i].0);
            }
            _ => out.push(all[i].0.clone()),
        }
        last = Some(i);
    }
    out
}

pub fn build_prompt(contexts: &[&str], question: &str) -> String {
    format!(
        "Context:\n{}\n\nQuestion: {question}",
        contexts.join("\n\n---\n\n")
    )
}

pub struct Ollama {
    base: String,
    agent: ureq::Agent,
}

impl Ollama {
    /// Only loopback hosts are accepted: document text must never leave the machine.
    pub fn new(base: &str) -> Result<Self> {
        let (_, host) = split_origin(base)?;
        if !is_loopback(&host) {
            return err("Ollama must run on this computer (localhost / 127.0.0.1)");
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(600)))
            .build()
            .new_agent();
        Ok(Self {
            base: base.trim().trim_end_matches('/').to_string(),
            agent,
        })
    }

    /// nomic-embed-text expects task prefixes: `search_document: ` / `search_query: `.
    pub fn embed(&self, prefix: &str, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        #[derive(Deserialize)]
        struct R {
            embeddings: Vec<Vec<f32>>,
        }
        let mut out = Vec::with_capacity(texts.len());
        for batch in texts.chunks(32) {
            let input: Vec<String> = batch.iter().map(|t| format!("{prefix}{t}")).collect();
            let r: R = self
                .agent
                .post(format!("{}/api/embed", self.base))
                .send_json(json!({"model": EMBED_MODEL, "input": input}))
                .map_err(|e| {
                    crate::Error(format!(
                        "Ollama embed failed ({e}). Is `ollama pull {EMBED_MODEL}` done?"
                    ))
                })?
                .body_mut()
                .with_config()
                .limit(64 * 1024 * 1024)
                .read_json()?;
            if r.embeddings.len() != batch.len() {
                return err("Ollama returned the wrong number of embeddings");
            }
            out.extend(r.embeddings);
        }
        Ok(out)
    }

    pub fn chat(&self, model: &str, prompt: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Msg {
            content: String,
        }
        #[derive(Deserialize)]
        struct R {
            message: Msg,
        }
        let body = json!({
            "model": model,
            "stream": false,
            "keep_alive": KEEP_ALIVE,
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        });
        let r: R = self
            .agent
            .post(format!("{}/api/chat", self.base))
            .send_json(body)
            .map_err(|e| {
                crate::Error(format!(
                    "Ollama chat failed ({e}). Is the model `{model}` pulled?"
                ))
            })?
            .body_mut()
            .read_json()?;
        Ok(r.message.content)
    }

    /// Load `model` now (an empty request), so the first question does not wait for it.
    pub fn warm(&self, model: &str) -> Result<()> {
        self.generate(json!({"model": model, "keep_alive": KEEP_ALIVE}))
    }

    /// Unload every chat model Ollama holds (its search model stays), freeing the GPU for the
    /// built-in AI.
    pub fn unload_chat(&self) -> Result<()> {
        #[derive(Deserialize)]
        struct M {
            name: String,
        }
        #[derive(Deserialize)]
        struct R {
            models: Vec<M>,
        }
        let r: R = self
            .agent
            .get(format!("{}/api/ps", self.base))
            .call()?
            .body_mut()
            .read_json()?;
        for m in r.models.iter().filter(|m| !m.name.contains("embed")) {
            self.generate(json!({"model": m.name, "keep_alive": 0}))?;
        }
        Ok(())
    }

    fn generate(&self, body: serde_json::Value) -> Result<()> {
        self.agent
            .post(format!("{}/api/generate", self.base))
            .send_json(body)?;
        Ok(())
    }

    pub fn models(&self) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct M {
            name: String,
        }
        #[derive(Deserialize)]
        struct R {
            models: Vec<M>,
        }
        let r: R = self
            .agent
            .get(format!("{}/api/tags", self.base))
            .call()?
            .body_mut()
            .read_json()?;
        Ok(r.models.into_iter().map(|m| m.name).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_windows() {
        assert!(chunk("  ").is_empty());
        assert_eq!(chunk("a b c"), vec!["a b c"]);
        let text: Vec<String> = (0..600).map(|i| i.to_string()).collect();
        let c = chunk(&text.join(" "));
        // starts at 0, 250, 500
        assert_eq!(c.len(), 3);
        assert!(c[0].starts_with("0 1 ") && c[0].ends_with(" 299"));
        assert!(c[1].starts_with("250 ") && c[1].ends_with(" 549"));
        assert!(c[2].starts_with("500 ") && c[2].ends_with(" 599"));
    }

    #[test]
    fn neighbouring_excerpts_are_joined_without_repeats() {
        let words: Vec<String> = (0..800).map(|i| format!("w{i}")).collect();
        let a = chunk(&words.join(" ")); // w0..299, w250..549, w500..799
        let b = chunk("another document");
        let all: Vec<(u8, String)> = a
            .into_iter()
            .map(|t| (1, t))
            .chain(b.into_iter().map(|t| (2, t)))
            .collect();
        let get = |i: usize| all[i].clone();
        // best hit first, whichever of its neighbours was found
        let e = excerpts(&[1, 3, 0, 2], get);
        assert_eq!(e, [words.join(" "), "another document".into()]);
        // not neighbours: kept apart, in rank order
        assert_eq!(excerpts(&[2, 0], get), [all[2].1.clone(), all[0].1.clone()]);
        // neighbours in the list, but different documents
        assert_eq!(excerpts(&[3, 2], get), [all[3].1.clone(), all[2].1.clone()]);
        assert!(excerpts(&[], get).is_empty());
    }

    #[test]
    fn only_the_closest_passages_are_kept_in_order() {
        let s = |w: &str| format!("{}.", vec![w; 40].join(" ")); // one 40-word sentence
        assert_eq!(passages(&[s("a"), s("b")].join(" ")), [s("a"), s("b")]);
        // no full stops: cut by length
        assert_eq!(passages(&vec!["x"; 150].join(" ")).len(), 3);

        // two neighbouring chunks that share 50 words, and a chunk of another document
        let shared = vec!["s"; CHUNK_OVERLAP].join(" ");
        let chunks = [
            [shared.clone(), s("a"), s("b"), shared.clone()].join(" "),
            [shared.clone(), s("c"), s("d")].join(" "),
            s("e"),
        ];
        assert_eq!(chunk_passages(&chunks[1]), [shared.clone(), s("c"), s("d")]);
        // closeness: the shared words, c and e match the question
        let vecs: Vec<Vec<Vec<f32>>> = chunks
            .iter()
            .map(|c| {
                let near = |p: &String| f32::from(p.starts_with(['s', 'c', 'e']));
                let ps = chunk_passages(c);
                ps.iter().map(|p| vec![near(p), 0.5]).collect()
            })
            .collect();
        let pick = |hits: &[usize], keep| {
            closest_passages(&[1.0, 0.0], hits, keep, |i| {
                (i == 2, chunks[i].as_str(), vecs[i].as_slice())
            })
        };
        // the second chunk alone keeps the words it shares with the first
        assert_eq!(pick(&[1], 2), [[shared.clone(), s("c")].join(" ")]);
        // with the first, they are read once; another document is never joined on
        let all = pick(&[2, 1, 0], 99);
        assert_eq!(
            all,
            [format!("{} {} {}", chunks[0], s("c"), s("d")), s("e")]
        );
        let last = pick(&[2, 1, 0], 4).pop();
        assert_eq!(last, Some(s("e")));
    }

    #[test]
    fn cosine_and_rank() {
        assert!((cosine(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-6);
        assert_eq!(cosine(&[1.0, 0.0], &[0.0, 1.0]), 0.0);
        assert_eq!(cosine(&[0.0, 0.0], &[1.0, 0.0]), 0.0);
        assert_eq!(cosine(&[1.0], &[1.0, 0.0]), 0.0);
        let vs: [&[f32]; 3] = [&[0.0, 1.0], &[1.0, 0.1], &[1.0, 0.0]];
        let r = top_k(&[1.0, 0.0], vs.into_iter(), 2);
        assert_eq!(r.iter().map(|x| x.0).collect::<Vec<_>>(), vec![2, 1]);
    }

    #[test]
    fn ollama_loopback_only() {
        assert!(Ollama::new("http://example.com:11434").is_err());
        assert!(Ollama::new(DEFAULT_OLLAMA).is_ok());
        assert!(Ollama::new("http://localhost:11434").is_ok());
    }
}
