//! How much of the JSON-LD parse thread's stack one chained context term uses, in this build.
//! Run by hand, `cargo test --test measure_context_stack -- --ignored --nocapture`; the figure
//! beside `MAX_CONTEXT_TERMS` in `src/document.rs` comes from it. Each trial runs in a child
//! process, since a stack overflow aborts the process.

use oxrdfio::{RdfFormat, RdfParser};

/// `{"@context":{"t0":"t1:x","t1":"t2:x",…},"@id":"urn:s","t0":"v"}`: each term's IRI starts
/// with the next term, so expanding one expands the whole chain, one recursion per term.
pub fn chain(terms: usize) -> String {
    let mut body = String::from("{\"@context\":{");
    for i in 0..terms {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!("\"t{i}\":\"t{}:x\"", i + 1));
    }
    body.push_str("},\"@id\":\"urn:s\",\"t0\":\"v\"}");
    body
}

#[test]
#[ignore = "a measurement, run by hand"]
fn chain_child() {
    let Ok(n) = std::env::var("IKIGAI_SOLID_CHAIN") else {
        return;
    };
    let body = chain(n.parse().unwrap());
    std::thread::Builder::new()
        .stack_size(ikigai_jsonld::JSON_LD_STACK)
        .spawn(move || {
            let format = RdfFormat::from_media_type("application/ld+json").unwrap();
            for quad in RdfParser::from_format(format).for_slice(body.as_bytes()) {
                let _ = quad;
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

fn survives(n: usize) -> bool {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "chain_child", "--test-threads=1"])
        .env("IKIGAI_SOLID_CHAIN", n.to_string())
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
#[ignore = "a measurement, run by hand"]
fn measure_stack_per_chained_term() {
    let (mut low, mut high) = (1usize, 1usize);
    while survives(high) {
        low = high;
        high *= 2;
    }
    while high - low > 1 {
        let mid = (low + high) / 2;
        if survives(mid) {
            low = mid
        } else {
            high = mid
        }
    }
    println!(
        "longest chain that survives on {} bytes of stack: {low} terms, about {} bytes per term",
        ikigai_jsonld::JSON_LD_STACK,
        ikigai_jsonld::JSON_LD_STACK / high
    );
}
