use hexcraft::rar::Rar;
#[test]
fn probe() {
    let dir = std::env::var_os("HEXCRAFT_VM_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-vm-work").join("vmfix"));
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "rar"))
        .collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = std::fs::read(&path).unwrap();
        let archive = match Rar::parse(&bytes) {
            Ok(a) => a,
            Err(e) => {
                println!("{name}: parse ERR {e:?}");
                continue;
            }
        };
        for e in archive.entries() {
            match archive.extract(e) {
                Ok(v) => println!(
                    "{name}: {} OK {} bytes crc={:08x} entry_crc={:08x}",
                    e.name,
                    v.len(),
                    crc32fast::hash(&v),
                    e.crc
                ),
                Err(err) => println!("{name}: {} ERR {err:?}", e.name),
            }
        }
    }
    panic!("probe done");
}
