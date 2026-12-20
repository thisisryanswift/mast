//! Ensures `rust-embed` always has a folder to embed.
//!
//! The real SPA is produced by `pnpm --dir web build`. In clean checkouts (before the
//! web build has run) a minimal fallback `index.html` is written so `cargo build`
//! and `cargo test` still work. An existing build is never overwritten.

use std::fs;
use std::path::Path;

const FALLBACK_INDEX: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>MAST</title>
  </head>
  <body>
    <main id="root">
      <h1>MAST</h1>
      <p>The web UI has not been built. Run <code>pnpm --dir web install &amp;&amp; pnpm --dir web build</code> and rebuild <code>mast</code>.</p>
    </main>
  </body>
</html>
"#;

fn main() {
    println!("cargo:rerun-if-changed=../../web/apps/ui/dist");
    println!("cargo:rerun-if-changed=build.rs");
    let dist = Path::new("../../web/apps/ui/dist");
    let index = dist.join("index.html");
    if !index.exists() {
        fs::create_dir_all(dist).expect("create web/apps/ui/dist");
        fs::write(&index, FALLBACK_INDEX).expect("write fallback index.html");
    }
}
