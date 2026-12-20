//! Speed and answer quality of the built-in AI on made-up documents with known answers.
//!
//!   ai_bench <search model.gguf> <chat model.gguf> <bench folder> [old] [k=5] [cut=0] [pass=5] [only=short] [sys=other system prompt] [show]
//!
//! `old` sends the prompt the app sent before excerpts were joined. Set GGML_DISABLE_VULKAN=1 to
//! measure the CPU on a PC. Prints one line per question, then the totals.
#![allow(clippy::unwrap_used, clippy::expect_used)] // a developer tool: stop at the first problem

use std::path::{Path, PathBuf};
use std::time::Instant;

use sv_client::{extract, local_ai, rag};

const SYSTEM: &str = "You are a helpful assistant. Answer ONLY using the provided context. If not found, say 'Not found in document'.";

/// Battery temperature (about the phone's temperature), where Android lets us read it.
fn celsius() -> String {
    std::fs::read_to_string("/sys/class/power_supply/battery/temp")
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok())
        .map_or("-".into(), |t| format!("{:.1}", t / 10.0))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opt = |k: &str| args.iter().find_map(|a| a.strip_prefix(&format!("{k}=")));
    let old = args.iter().any(|a| a == "old");
    let k: usize = opt("k").map_or(rag::TOP_K, |v| v.parse().unwrap());
    let cut: f32 = opt("cut").map_or(0.0, |v| v.parse().unwrap());
    let (embed, chat, dir) = (
        PathBuf::from(&args[0]),
        PathBuf::from(&args[1]),
        Path::new(&args[2]),
    );

    let mut chunks: Vec<(String, String)> = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(dir.join("docs"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    files.sort();
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        for c in rag::chunk(
            &extract::text(&name, &std::fs::read(&f).unwrap())
                .unwrap()
                .unwrap(),
        ) {
            chunks.push((name.clone(), c));
        }
    }
    let texts: Vec<String> = chunks.iter().map(|c| c.1.clone()).collect();
    let vecs = local_ai::embed(&embed, "search_document: ", &texts).unwrap();

    let parts: Vec<Vec<Vec<f32>>> = texts
        .iter()
        .filter(|_| opt("pass").is_some())
        .map(|t| local_ai::embed(&embed, "search_document: ", &rag::chunk_passages(t)).unwrap())
        .collect();

    println!(
        "kind\tok\tfound\texcerpts\tload_ms\tembed_ms\tprompt_tok\tread_ms\tfirst_ms\tans_tok\twrite_ms\ttok/s\ttotal_ms\ttemp\tanswer"
    );
    let mut questions: Vec<[String; 4]> = std::fs::read_to_string(dir.join("questions.tsv"))
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let f: Vec<String> = l.split('\t').map(str::to_string).collect();
            f.try_into().unwrap()
        })
        .filter(|q: &[String; 4]| opt("only").is_none_or(|o| q[0] == o))
        .collect();
    let mut again = questions[0].clone(); // the same question once more: a warm start
    again[0] = "repeat".into();
    questions.push(again);

    let (mut ok, mut found, mut sum, mut cpu) = (0, 0, [0f64; 6], String::new());
    for [kind, source, answers, q] in &questions {
        let at = Instant::now();
        let v = local_ai::embed(&embed, "search_query: ", std::slice::from_ref(q)).unwrap();
        let embed_ms = at.elapsed().as_secs_f64() * 1e3;
        let mut hits = rag::top_k(&v[0], vecs.iter().map(Vec::as_slice), k);
        let best = hits[0].1;
        hits.retain(|h| h.1 >= best - cut || cut == 0.0);
        let has = source == "-" || hits.iter().any(|h| &chunks[h.0].0 == source);
        let ids: Vec<usize> = hits.iter().map(|h| h.0).collect();
        let ctx = if old {
            ids.iter().map(|&i| chunks[i].1.clone()).collect()
        } else {
            rag::excerpts(&ids, |i| chunks[i].clone())
        };
        let ctx = match opt("pass") {
            Some(n) => rag::closest_passages(&v[0], &hits, n.parse().unwrap(), |i| {
                (&chunks[i].0, &chunks[i].1, &parts[i])
            }),
            None => ctx,
        };
        if args.iter().any(|a| a == "show") {
            eprintln!("\n### {q}\n{}", ctx.join("\n---\n"));
        }
        let prompt = rag::build_prompt(&ctx.iter().map(String::as_str).collect::<Vec<_>>(), q);
        let (a, t) =
            local_ai::chat(&chat, opt("sys").unwrap_or(SYSTEM), &prompt, &mut |_| true).unwrap();
        let total = at.elapsed().as_secs_f64() * 1e3;
        cpu.clone_from(&t.cpu);
        let low = a.to_lowercase();
        let right = answers.split('|').any(|w| low.contains(w));
        ok += usize::from(right);
        found += usize::from(has);
        for (s, x) in sum.iter_mut().zip([
            t.prompt_tokens as f64,
            t.read_ms,
            embed_ms + t.first_token_ms,
            t.answer_tokens as f64,
            t.write_ms,
            total,
        ]) {
            *s += x;
        }
        println!(
            "{kind}\t{}\t{}\t{}\t{:.0}\t{embed_ms:.0}\t{}\t{:.0}\t{:.0}\t{}\t{:.0}\t{:.1}\t{total:.0}\t{}\t{}",
            if right { "yes" } else { "NO" },
            if has { "yes" } else { "NO" },
            ids.len(),
            t.load_ms,
            t.prompt_tokens,
            t.read_ms,
            embed_ms + t.first_token_ms,
            t.answer_tokens,
            t.write_ms,
            t.tokens_per_s,
            celsius(),
            a.replace('\n', " / "),
        );
    }
    let n = questions.len() as f64;
    println!("\n{cpu}");
    println!(
        "right {ok}/{n}, source found {found}/{n}; on average: prompt {:.0} tokens read in {:.0} ms ({:.1}/s), first word {:.0} ms, answer {:.0} tokens in {:.0} ms, total {:.0} ms; peak memory {:?} MB",
        sum[0] / n,
        sum[1] / n,
        sum[0] * 1e3 / sum[1],
        sum[2] / n,
        sum[3] / n,
        sum[4] / n,
        sum[5] / n,
        local_ai::peak_mb(),
    );
}
