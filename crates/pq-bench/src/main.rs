use pq_bench::run_benchmark;

fn main() {
    let metrics = run_benchmark();
    println!("# Post-Quantum Signature Benchmark Results (RFC-003)\n");
    println!("| Scheme | Public Key (bytes) | Signature (bytes) | Signing (ms) | Verify 1x (ms) | Verify 1000x (ms) | Peak Mem (bytes) |");
    println!("|---|---|---|---|---|---|---|");
    for m in &metrics {
        println!(
            "| {} | {} | {} | {:.4} | {:.4} | {:.4} | {} |",
            m.scheme_name,
            m.public_key_size_bytes,
            m.signature_size_bytes,
            m.signing_latency_ms,
            m.verification_latency_single_ms,
            m.verification_latency_batch_1000_ms,
            m.peak_memory_footprint_bytes
        );
    }

    println!("\n```json");
    println!("{{");
    println!("  \"benchmarks\": [");
    for (i, m) in metrics.iter().enumerate() {
        println!("    {{");
        println!("      \"scheme_name\": \"{}\",", m.scheme_name);
        println!("      \"public_key_size_bytes\": {},", m.public_key_size_bytes);
        println!("      \"signature_size_bytes\": {},", m.signature_size_bytes);
        println!("      \"signing_latency_ms\": {},", m.signing_latency_ms);
        println!("      \"verification_latency_single_ms\": {},", m.verification_latency_single_ms);
        println!("      \"verification_latency_batch_1000_ms\": {},", m.verification_latency_batch_1000_ms);
        println!("      \"peak_memory_footprint_bytes\": {}", m.peak_memory_footprint_bytes);
        if i + 1 == metrics.len() {
            println!("    }}");
        } else {
            println!("    }},");
        }
    }
    println!("  ]");
    println!("}};");
    println!("```");
}
