use hexcraft::apfs::ApfsContainer;
use sha2::{Digest, Sha256};

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/opencode/apfs-container.raw".into());
    let data = std::fs::read(&path).unwrap();
    let c = ApfsContainer::parse(&data).expect("parse");
    println!(
        "block_size={} block_count={} xid={} warnings={:?}",
        c.block_size(),
        c.block_count(),
        c.xid(),
        c.warnings()
    );
    for (vi, v) in c.volumes().iter().enumerate() {
        println!("vol {vi} name={:?} entries={}", v.name, c.entries(vi).len());
        for e in c.entries(vi) {
            println!(
                "  entry inode={} parent={} kind={:?} size={} name={:?}",
                e.inode, e.parent, e.kind, e.size, e.name
            );
        }
    }
    // find sparse by name in any volume
    for vi in 0..c.volumes().len() {
        for e in c.entries(vi) {
            if e.name == "sparse" {
                let vol = c.volume(vi).unwrap();
                println!(
                    "sparse vol={vi} inode={} size={} file_size={:?}",
                    e.inode,
                    e.size,
                    vol.file_size(e.inode)
                );
                for x in vol.extents(e.inode) {
                    println!(
                        "  extent logical={} len={} block={} end={}",
                        x.logical,
                        x.length,
                        x.block,
                        x.logical + x.length
                    );
                }
                let f = c.read_file(vi, e.inode).expect("read_file");
                let mut h = Sha256::new();
                h.update(&f);
                println!("read len={} sha256={:x}", f.len(), h.finalize());
                let nz = f.iter().filter(|&&b| b != 0).count();
                println!(
                    "nonzero={} ({:.1}%)",
                    nz,
                    100.0 * nz as f64 / f.len() as f64
                );
                // runs
                let mut runs = Vec::new();
                let mut i = 0;
                while i < f.len() {
                    let z = f[i] == 0;
                    let s = i;
                    while i < f.len() && (f[i] == 0) == z {
                        i += 1;
                    }
                    runs.push((s, i - s, z));
                }
                println!("runs (first 40): {:?}", &runs[..runs.len().min(40)]);
                println!("num_runs={}", runs.len());
                // expected
                let mut exp = Vec::new();
                exp.extend_from_slice(b"start".repeat(10000).as_slice());
                exp.resize(20 << 20, 0);
                exp.extend_from_slice(b"middle");
                exp.resize(24 << 20, 0);
                let mut h = Sha256::new();
                h.update(&exp);
                println!("expected len={} sha256={:x}", exp.len(), h.finalize());
                let first_diff = f.iter().zip(exp.iter()).position(|(a, b)| a != b);
                println!("first_diff={:?}", first_diff.map(|p| (p, f[p], exp[p])));
                if let Some(p) = first_diff {
                    println!(
                        "  got[{p}..{}] = {:?}",
                        p + 32,
                        &f[p..(p + 32).min(f.len())]
                    );
                }
                // check 'middle' present?
                let pos: Vec<usize> = f
                    .windows(6)
                    .enumerate()
                    .filter(|(_, w)| *w == b"middle")
                    .map(|(i, _)| i)
                    .collect();
                println!("middle at {:?}", &pos[..pos.len().min(10)]);
            }
        }
    }
}
