//! Memory used for hostile `scopes_supported` lists. Alone in its own binary, because it
//! measures the whole process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use mast_mcp::{DiscoveredOAuthMetadata, MAX_SCOPES};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(live, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn a_dense_scope_list_is_skipped_instead_of_stored() {
    // Nothing worth keeping, then more scopes than are kept, then as much again.
    let noise = r#"{"a":[1,{"b":null}]},[[],[2.5]],7,-7,true,null,"not a scope","#.repeat(20_000);
    let scopes: String = (0..50_000).map(|i| format!("\"s{i}\",")).collect();
    let document = format!(
        r#"{{"issuer":"i","authorization_endpoint":"a","token_endpoint":"t",
            "scopes_supported":[{noise}{scopes}{noise}"last"]}}"#
    );
    assert!(document.len() > 2 * 1024 * 1024);

    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let metadata: DiscoveredOAuthMetadata = serde_json::from_str(&document).unwrap();
    let used = PEAK.load(Relaxed) - before;

    let expected: Vec<String> = (0..MAX_SCOPES).map(|i| format!("s{i}")).collect();
    assert_eq!(metadata.scopes_supported, expected);
    assert!(used < 128 * 1024, "used {used} bytes");
}
