//! Tests for the Docker artifact reader, on synthetic overlay2 roots and
//! `docker save` tars.

use hexcraft::docker::{DockerRoot, MAX_STACK_LAYERS, Repositories};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Temporary roots
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> TempDir {
        let path =
            std::env::temp_dir().join(format!("hexcraft-docker-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, relative: &str) -> PathBuf {
        self.path.join(relative)
    }

    fn write(&self, relative: &str, data: &[u8]) {
        let path = self.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, data).expect("write file");
    }

    fn mkdir(&self, relative: &str) {
        fs::create_dir_all(self.join(relative)).expect("create dir");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Synthetic Docker root pieces
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn chain_id(previous: &str, diff: &str) -> String {
    if previous.is_empty() {
        diff.to_string()
    } else {
        format!(
            "sha256:{}",
            sha256_hex(format!("{previous} {diff}").as_bytes())
        )
    }
}

fn diff_id(seed: u8) -> String {
    format!("sha256:{}", format!("{seed:02x}").repeat(32))
}

fn image_id(seed: u8) -> String {
    format!("sha256:{}", format!("{seed:02x}").repeat(32))
}

fn write_layer(root: &TempDir, cache_id: &str, files: &[(&str, &[u8])]) {
    root.mkdir(&format!("overlay2/{cache_id}/diff"));
    root.mkdir(&format!("overlay2/{cache_id}/work"));
    root.mkdir(&format!("overlay2/{cache_id}/merged"));
    root.write(&format!("overlay2/{cache_id}/link"), cache_id.as_bytes());
    for (path, data) in files {
        root.write(&format!("overlay2/{cache_id}/diff/{path}"), data);
    }
}

fn write_layerdb(
    root: &TempDir,
    chain: &str,
    cache_id: &str,
    diff: &str,
    parent: Option<&str>,
    size: u64,
) {
    let hex = chain.strip_prefix("sha256:").unwrap_or(chain);
    let base = format!("image/overlay2/layerdb/sha256/{hex}");
    root.write(&format!("{base}/cache-id"), cache_id.as_bytes());
    root.write(&format!("{base}/diff"), diff.as_bytes());
    if let Some(parent) = parent {
        root.write(&format!("{base}/parent"), parent.as_bytes());
    }
    root.write(&format!("{base}/size"), size.to_string().as_bytes());
}

fn write_image_config(root: &TempDir, id: &str, diff_ids: &[&str], created: &str) {
    let hex = id.strip_prefix("sha256:").unwrap_or(id);
    let diff_ids: Vec<String> = diff_ids.iter().map(|diff| format!("\"{diff}\"")).collect();
    let config = format!(
        "{{\"created\":\"{created}\",\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[{}]}},\"config\":{{\"Env\":[\"PATH=/bin\"]}}}}",
        diff_ids.join(",")
    );
    root.write(
        &format!("image/overlay2/imagedb/content/sha256/{hex}"),
        config.as_bytes(),
    );
}

fn write_repositories(root: &TempDir, repository: &str, tag: &str, id: &str) {
    let text = format!("{{\"Repositories\":{{\"{repository}\":{{\"{tag}\":\"{id}\"}}}}}}");
    root.write("image/overlay2/repositories.json", text.as_bytes());
}

// ---------------------------------------------------------------------------
// TAR builder
// ---------------------------------------------------------------------------

fn tar_header(name: &str, size: usize, typeflag: u8, link: Option<&str>) -> [u8; 512] {
    let mut header = [0u8; 512];
    let name = name.as_bytes();
    let length = name.len().min(100);
    header[..length].copy_from_slice(&name[..length]);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    if let Some(link) = link {
        let link = link.as_bytes();
        let length = link.len().min(100);
        header[157..157 + length].copy_from_slice(&link[..length]);
    }
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
    header
}

struct TarFile {
    name: String,
    data: Vec<u8>,
    typeflag: u8,
    link: Option<String>,
}

impl TarFile {
    fn file(name: &str, data: &[u8]) -> TarFile {
        TarFile {
            name: name.to_string(),
            data: data.to_vec(),
            typeflag: b'0',
            link: None,
        }
    }

    fn hard_link(name: &str, target: &str) -> TarFile {
        TarFile {
            name: name.to_string(),
            data: Vec::new(),
            typeflag: b'1',
            link: Some(target.to_string()),
        }
    }
}

fn tar(files: &[TarFile]) -> Vec<u8> {
    let mut out = Vec::new();
    for file in files {
        out.extend_from_slice(&tar_header(
            &file.name,
            file.data.len(),
            file.typeflag,
            file.link.as_deref(),
        ));
        out.extend_from_slice(&file.data);
        let padding = (512 - file.data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, padding));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

fn layer_tar(files: &[TarFile]) -> Vec<u8> {
    tar(files)
}

fn image_config_json(diff_ids: &[&str], created: &str) -> Vec<u8> {
    let diff_ids: Vec<String> = diff_ids.iter().map(|diff| format!("\"{diff}\"")).collect();
    format!(
        "{{\"created\":\"{created}\",\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[{}]}},\"config\":{{\"Env\":[\"PATH=/bin\"]}}}}",
        diff_ids.join(",")
    )
    .into_bytes()
}

fn manifest_json(config: &str, repository: &str, tag: &str, layers: &[&str]) -> Vec<u8> {
    let layers: Vec<String> = layers.iter().map(|layer| format!("\"{layer}\"")).collect();
    format!(
        "[{{\"Config\":\"{config}\",\"Repositories\":{{\"{repository}\":{{\"{tag}\":\"top\"}}}},\"Layers\":[{}]}}]",
        layers.join(",")
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// overlay2 layout
// ---------------------------------------------------------------------------

#[test]
fn overlay_layout_and_link_map() {
    let root = TempDir::new("overlay-layout");
    write_layer(&root, "layerA", &[("etc/a.txt", b"a")]);
    root.mkdir("overlay2/l");

    #[cfg(unix)]
    std::os::unix::fs::symlink("../layerA/diff", root.join("overlay2/l/AAAA"))
        .expect("create link");
    #[cfg(not(unix))]
    root.write("overlay2/l/AAAA", b"../layerA/diff");

    let docker = DockerRoot::open(root.path()).expect("open root");
    let overlay = docker.overlay2().expect("overlay2");
    let layer = overlay.layer("layerA").expect("layer");
    assert_eq!(layer.id, "layerA");
    assert_eq!(layer.diff, root.join("overlay2/layerA/diff"));
    assert_eq!(layer.work, Some(root.join("overlay2/layerA/work")));
    assert_eq!(layer.merged, Some(root.join("overlay2/layerA/merged")));
    assert_eq!(layer.link.as_deref(), Some("layerA"));
    assert_eq!(overlay.link_target("AAAA"), Some("layerA"));
    assert_eq!(overlay.layers().len(), 1);
}

#[test]
fn overlay_link_map_rejects_escaping_targets() {
    let root = TempDir::new("overlay-link-escape");
    root.mkdir("overlay2/l");
    root.write("overlay2/l/EVIL", b"../../etc/diff");
    root.write("overlay2/l/OK", b"../layer/diff");

    let docker = DockerRoot::open(root.path()).expect("open root");
    let overlay = docker.overlay2().expect("overlay2");
    assert_eq!(overlay.link_target("EVIL"), None);
    assert_eq!(overlay.link_target("OK"), Some("layer"));
}

// ---------------------------------------------------------------------------
// repositories.json
// ---------------------------------------------------------------------------

#[test]
fn repositories_from_both_locations() {
    let root = TempDir::new("repositories");
    root.mkdir("overlay2");
    let alpha = image_id(0x11);
    let beta = image_id(0x22);
    let dev = image_id(0x33);
    root.write(
        "repositories.json",
        format!("{{\"Repositories\":{{\"alpha\":{{\"latest\":\"{alpha}\"}}}}}}").as_bytes(),
    );
    root.write(
        "image/overlay2/repositories.json",
        format!(
            "{{\"Repositories\":{{\"beta\":{{\"v1\":\"{beta}\"}},\"alpha\":{{\"dev\":\"{dev}\"}}}}}}"
        )
        .as_bytes(),
    );

    let docker = DockerRoot::open(root.path()).expect("open root");
    let repositories = docker.repositories();
    assert_eq!(
        repositories.resolve("alpha").as_deref(),
        Some(alpha.as_str())
    );
    assert_eq!(
        repositories.resolve("alpha:dev").as_deref(),
        Some(dev.as_str())
    );
    assert_eq!(
        repositories.resolve("beta:v1").as_deref(),
        Some(beta.as_str())
    );
    assert_eq!(repositories.resolve("missing"), None);
    assert_eq!(
        repositories.tags_for(&alpha),
        vec!["alpha:latest".to_string()]
    );
    assert_eq!(repositories.image_ids().len(), 3);
    // Images are listed even without an imagedb config.
    assert_eq!(docker.images().len(), 3);
}

#[test]
fn repositories_plain_form_and_short_ids() {
    let repositories =
        Repositories::parse(br#"{"ubuntu":{"latest":"abcdef0123","20.04":"sha256:ABCDEF"}}"#)
            .expect("parse");
    assert_eq!(
        repositories.resolve("ubuntu").as_deref(),
        Some("sha256:abcdef0123")
    );
    assert_eq!(
        repositories.resolve("ubuntu:20.04").as_deref(),
        Some("sha256:abcdef")
    );
    assert_eq!(Repositories::parse(b"{not json"), None);
    assert_eq!(Repositories::parse(b"[]"), None);
}

// ---------------------------------------------------------------------------
// layerdb and layer stack
// ---------------------------------------------------------------------------

#[test]
fn layerdb_metadata_and_ordered_stack() {
    let root = TempDir::new("layer-stack");
    let image = image_id(0xAA);
    let first_diff = diff_id(0x11);
    let second_diff = diff_id(0x22);
    let first_chain = chain_id("", &first_diff);
    let second_chain = chain_id(&first_chain, &second_diff);

    write_layer(&root, "cache1", &[("etc/base.txt", b"base")]);
    write_layer(&root, "cache2", &[("etc/top.txt", b"top")]);
    write_layerdb(&root, &first_chain, "cache1", &first_diff, None, 100);
    write_layerdb(
        &root,
        &second_chain,
        "cache2",
        &second_diff,
        Some(&first_chain),
        250,
    );
    write_image_config(
        &root,
        &image,
        &[first_diff.as_str(), second_diff.as_str()],
        "2024-01-01T00:00:00Z",
    );
    write_repositories(&root, "stack", "latest", &image);

    let docker = DockerRoot::open(root.path()).expect("open root");
    let layerdb = docker.layerdb();
    assert_eq!(layerdb.len(), 2);
    let second = layerdb
        .iter()
        .find(|entry| entry.chain_id == second_chain)
        .expect("second layerdb entry");
    assert_eq!(second.cache_id.as_deref(), Some("cache2"));
    assert_eq!(second.diff_id.as_deref(), Some(second_diff.as_str()));
    assert_eq!(second.parent.as_deref(), Some(first_chain.as_str()));
    assert_eq!(second.size, Some(250));

    let layers = docker.layers("stack");
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0].diff_id, first_diff);
    assert_eq!(layers[0].chain_id.as_deref(), Some(first_chain.as_str()));
    assert_eq!(layers[0].cache_id.as_deref(), Some("cache1"));
    assert_eq!(layers[0].size, Some(100));
    assert_eq!(layers[0].path, Some(root.join("overlay2/cache1/diff")));
    assert_eq!(layers[1].cache_id.as_deref(), Some("cache2"));

    // Id, short id and tag all resolve; an unknown image yields nothing.
    assert_eq!(docker.layers(&image).len(), 2);
    assert_eq!(docker.layers("sha256:aaaaaaaa").len(), 2);
    assert_eq!(docker.layers("stack:latest").len(), 2);
    assert!(docker.layers("nope").is_empty());

    let listed = docker
        .images()
        .iter()
        .find(|listed| listed.id == image)
        .expect("image listed");
    assert_eq!(listed.tags, vec!["stack:latest".to_string()]);
    assert_eq!(listed.created.as_deref(), Some("2024-01-01T00:00:00Z"));
    assert_eq!(listed.size, Some(350));
}

#[test]
fn layer_stack_is_capped() {
    let root = TempDir::new("layer-cap");
    let image = image_id(0xBB);
    let diffs: Vec<String> = (0..MAX_STACK_LAYERS + 100)
        .map(|index| format!("sha256:{index:064x}"))
        .collect();
    let refs: Vec<&str> = diffs.iter().map(String::as_str).collect();
    write_image_config(&root, &image, &refs, "2024-01-01T00:00:00Z");
    write_repositories(&root, "cap", "latest", &image);

    let docker = DockerRoot::open(root.path()).expect("open root");
    assert_eq!(docker.layers("cap").len(), MAX_STACK_LAYERS);
}

// ---------------------------------------------------------------------------
// Reading through the stack
// ---------------------------------------------------------------------------

#[test]
fn read_file_through_layer_stack() {
    let root = TempDir::new("read-through");
    let image = image_id(0xCC);
    let d1 = diff_id(0x01);
    let d2 = diff_id(0x02);
    let d3 = diff_id(0x03);
    let c1 = chain_id("", &d1);
    let c2 = chain_id(&c1, &d2);
    let c3 = chain_id(&c2, &d3);

    write_layer(
        &root,
        "base",
        &[
            ("etc/base.txt", b"base"),
            ("etc/override.txt", b"base"),
            ("etc/removed.txt", b"base"),
            ("etc/keep.txt", b"base"),
            ("etc/linkfile.txt", b"base"),
            ("secret/hidden.txt", b"base"),
            ("shared/one.txt", b"base"),
            ("dirfile/child.txt", b"base"),
        ],
    );
    write_layer(
        &root,
        "middle",
        &[
            ("etc/override.txt", b"middle"),
            ("etc/.wh.removed.txt", b""),
            ("secret/.wh..wh..opq", b""),
            ("shared/two.txt", b"middle"),
            ("dirfile", b"now a file"),
        ],
    );
    write_layer(
        &root,
        "top",
        &[
            ("etc/override.txt", b"top"),
            ("secret/visible.txt", b"top"),
            ("shared/three.txt", b"top"),
        ],
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            "/etc/passwd",
            root.join("overlay2/top/diff/etc/linkfile.txt"),
        )
        .expect("symlink");
        std::os::unix::fs::symlink("/tmp", root.join("overlay2/top/diff/linkdir"))
            .expect("symlink");
        std::os::unix::fs::symlink("/etc/passwd", root.join("overlay2/base/diff/linkout"))
            .expect("symlink");
    }

    write_layerdb(&root, &c1, "base", &d1, None, 10);
    write_layerdb(&root, &c2, "middle", &d2, Some(&c1), 20);
    write_layerdb(&root, &c3, "top", &d3, Some(&c2), 30);
    write_image_config(
        &root,
        &image,
        &[d1.as_str(), d2.as_str(), d3.as_str()],
        "2024-01-01T00:00:00Z",
    );
    write_repositories(&root, "read", "latest", &image);

    let docker = DockerRoot::open(root.path()).expect("open root");
    assert_eq!(
        docker.read_file("read", "etc/base.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "etc/override.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "etc/keep.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(docker.read_file("read", "etc/removed.txt"), None);
    assert_eq!(docker.read_file("read", "secret/hidden.txt"), None);
    assert_eq!(
        docker.read_file("read", "secret/visible.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "shared/one.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "shared/two.txt"),
        Some(b"middle".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "shared/three.txt"),
        Some(b"top".to_vec())
    );
    // The middle layer replaced the directory with a file.
    assert_eq!(docker.read_file("read", "dirfile/child.txt"), None);
    // Hostile paths never reach the filesystem.
    assert_eq!(docker.read_file("read", "../etc/base.txt"), None);
    assert_eq!(
        docker.read_file("read", "/etc/base.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(
        docker.read_file("read", "//etc/base.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(docker.read_file("read", "etc/../../etc/base.txt"), None);
    assert_eq!(docker.read_file("read", ""), None);
    assert_eq!(docker.read_file("read", "etc/.wh.removed.txt"), None);
    assert_eq!(docker.read_file("read", "missing.txt"), None);
    assert_eq!(docker.read_file("unknown", "etc/base.txt"), None);

    #[cfg(unix)]
    {
        // A symlink hides the lower file and is never followed on the host.
        assert_eq!(docker.read_file("read", "etc/linkfile.txt"), None);
        assert_eq!(docker.read_file("read", "linkout"), None);
        assert_eq!(docker.read_file("read", "linkdir/passwd"), None);
    }
}

// ---------------------------------------------------------------------------
// Container config
// ---------------------------------------------------------------------------

#[test]
fn container_config_and_hostconfig() {
    let root = TempDir::new("containers");
    root.mkdir("overlay2");
    root.write(
        "containers/abc/config.v2.json",
        br#"{
            "ID": "abc",
            "Created": "2024-01-02T03:04:05.123456789Z",
            "Path": "/usr/sbin/nginx",
            "Args": ["-g", "daemon off;"],
            "Name": "/web",
            "Image": "sha256:deadbeef",
            "Config": {
                "Image": "nginx:latest",
                "Env": ["PATH=/usr/bin", "FOO=bar"],
                "Cmd": ["ignored"],
                "Mounts": [
                    {"Type": "tmpfs", "Source": "", "Destination": "/tmp", "Mode": "", "RW": true}
                ]
            },
            "MountPoints": {
                "/data": {"Type": "bind", "Source": "/srv/data", "Destination": "/data", "Mode": "rw", "RW": true},
                "/cache": {"Type": "volume", "Source": "/var/lib/docker/volumes/cache/_data", "Destination": "/cache", "Mode": "", "RW": false}
            }
        }"#,
    );
    root.write(
        "containers/abc/hostconfig.json",
        br#"{
            "NetworkMode": "host",
            "Binds": ["/host:/container:ro"],
            "PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]},
            "Privileged": true,
            "AutoRemove": true,
            "RestartPolicy": {"Name": "always", "MaximumRetryCount": 0}
        }"#,
    );
    // A container with a damaged config is skipped, not fatal.
    root.write("containers/broken/config.v2.json", b"{not json");

    let docker = DockerRoot::open(root.path()).expect("open root");
    assert_eq!(docker.containers().len(), 1);
    let container = &docker.containers()[0];
    assert_eq!(container.id, "abc");
    assert_eq!(container.config.name, "web");
    assert_eq!(container.config.image, "sha256:deadbeef");
    assert_eq!(container.config.created, "2024-01-02T03:04:05.123456789Z");
    assert_eq!(
        container.config.command,
        vec![
            "/usr/sbin/nginx".to_string(),
            "-g".to_string(),
            "daemon off;".to_string()
        ]
    );
    assert_eq!(
        container.config.env,
        vec!["PATH=/usr/bin".to_string(), "FOO=bar".to_string()]
    );
    let mounts = &container.config.mounts;
    assert_eq!(mounts.len(), 3);
    let cache = mounts
        .iter()
        .find(|mount| mount.destination == "/cache")
        .unwrap();
    assert_eq!(cache.kind, "volume");
    assert!(!cache.rw);
    let data = mounts
        .iter()
        .find(|mount| mount.destination == "/data")
        .unwrap();
    assert_eq!(data.source, "/srv/data");
    assert!(data.rw);

    let host = &container.host_config;
    assert_eq!(host.network_mode, "host");
    assert_eq!(host.binds, vec!["/host:/container:ro".to_string()]);
    assert_eq!(
        host.port_bindings,
        vec!["80/tcp -> 127.0.0.1:8080".to_string()]
    );
    assert!(host.privileged);
    assert!(host.auto_remove);
    assert_eq!(host.restart_policy, "always");
}

// ---------------------------------------------------------------------------
// docker save image tars
// ---------------------------------------------------------------------------

fn image_tar() -> Vec<u8> {
    let d1 = diff_id(0x31);
    let d2 = diff_id(0x32);
    let config_name = format!("{}.json", "ab".repeat(32));

    let base = layer_tar(&[
        TarFile::file("etc/base-only.txt", b"base"),
        TarFile::file("etc/a.txt", b"base"),
        TarFile::file("etc/gone.txt", b"base"),
        TarFile::file("opaque/hidden.txt", b"base"),
        TarFile::file("bin/busybox", b"busybox-binary"),
        TarFile::hard_link("bin/sh", "bin/busybox"),
    ]);
    let top = layer_tar(&[
        TarFile::file("etc/a.txt", b"top"),
        TarFile::file("etc/.wh.gone.txt", b""),
        TarFile::file("opaque/.wh..wh..opq", b""),
        TarFile::file("opaque/visible.txt", b"top"),
    ]);

    tar(&[
        TarFile::file(
            "manifest.json",
            &manifest_json(
                &config_name,
                "tar/image",
                "latest",
                &["l1/layer.tar", "l2/layer.tar"],
            ),
        ),
        TarFile::file(
            &config_name,
            &image_config_json(&[d1.as_str(), d2.as_str()], "2024-02-03T04:05:06Z"),
        ),
        TarFile::file("l1/layer.tar", &base),
        TarFile::file("l2/layer.tar", &top),
    ])
}

fn oci_tar() -> Vec<u8> {
    let d1 = diff_id(0x61);
    let d2 = diff_id(0x62);
    let base = layer_tar(&[
        TarFile::file("etc/a.txt", b"base"),
        TarFile::file("etc/gone.txt", b"base"),
    ]);
    let top = layer_tar(&[
        TarFile::file("etc/a.txt", b"top"),
        TarFile::file("etc/.wh.gone.txt", b""),
    ]);
    let config = image_config_json(&[d1.as_str(), d2.as_str()], "2024-03-04T05:06:07Z");
    let config_digest = format!("sha256:{}", sha256_hex(&config));
    let base_digest = format!("sha256:{}", sha256_hex(&base));
    let top_digest = format!("sha256:{}", sha256_hex(&top));
    let manifest = format!(
        "{{\"schemaVersion\":2,\"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\"digest\":\"{config_digest}\",\"size\":{}}},\"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\"digest\":\"{base_digest}\",\"size\":{}}},{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\"digest\":\"{top_digest}\",\"size\":{}}}]}}",
        config.len(),
        base.len(),
        top.len()
    );
    let manifest_digest = sha256_hex(manifest.as_bytes());
    let index = format!(
        "{{\"schemaVersion\":2,\"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:{manifest_digest}\",\"size\":{},\"annotations\":{{\"org.opencontainers.image.ref.name\":\"oci/image:v1\"}}}}]}}",
        manifest.len()
    );
    tar(&[
        TarFile::file("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
        TarFile::file("index.json", index.as_bytes()),
        TarFile::file(
            &format!("blobs/sha256/{manifest_digest}"),
            manifest.as_bytes(),
        ),
        TarFile::file(
            &format!(
                "blobs/sha256/{}",
                config_digest.strip_prefix("sha256:").unwrap()
            ),
            &config,
        ),
        TarFile::file(
            &format!(
                "blobs/sha256/{}",
                base_digest.strip_prefix("sha256:").unwrap()
            ),
            &base,
        ),
        TarFile::file(
            &format!(
                "blobs/sha256/{}",
                top_digest.strip_prefix("sha256:").unwrap()
            ),
            &top,
        ),
    ])
}

#[test]
fn oci_image_layout_layers() {
    let bytes = oci_tar();
    let docker = DockerRoot::open_tar(&bytes).expect("open OCI tar");
    assert_eq!(docker.images().len(), 1);
    let image = &docker.images()[0];
    assert_eq!(image.tags, vec!["oci/image:v1".to_string()]);
    assert_eq!(docker.layers("oci/image:v1").len(), 2);
    assert_eq!(
        docker.read_file("oci/image:v1", "etc/a.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(docker.read_file("oci/image:v1", "etc/gone.txt"), None);
}

#[test]
fn image_tar_layers_through_the_stack() {
    let bytes = image_tar();
    let docker = DockerRoot::open_tar(&bytes).expect("open tar");
    assert_eq!(docker.images().len(), 1);
    let image = &docker.images()[0];
    assert_eq!(image.id, format!("sha256:{}", "ab".repeat(32)));
    assert_eq!(image.tags, vec!["tar/image:latest".to_string()]);
    assert_eq!(image.created.as_deref(), Some("2024-02-03T04:05:06Z"));

    let layers = docker.layers("tar/image");
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0].diff_id, diff_id(0x31));
    assert_eq!(layers[1].diff_id, diff_id(0x32));
    assert!(layers[0].chain_id.is_some());
    assert!(layers[0].cache_id.is_none());
    assert_eq!(docker.layers("tar/image:latest").len(), 2);
    assert!(docker.layers("sha256:abab").len() == 2);

    assert_eq!(
        docker.read_file("tar/image", "etc/a.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(
        docker.read_file("tar/image", "etc/base-only.txt"),
        Some(b"base".to_vec())
    );
    assert_eq!(docker.read_file("tar/image", "etc/gone.txt"), None);
    assert_eq!(docker.read_file("tar/image", "opaque/hidden.txt"), None);
    assert_eq!(
        docker.read_file("tar/image", "opaque/visible.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(
        docker.read_file("tar/image", "bin/sh"),
        Some(b"busybox-binary".to_vec())
    );
    assert_eq!(docker.read_file("tar/image", "../etc/a.txt"), None);
    assert_eq!(
        docker.read_file("tar/image", "/etc/a.txt"),
        Some(b"top".to_vec())
    );
    assert_eq!(docker.read_file("tar/image", "etc/.wh.gone.txt"), None);
}

#[test]
fn image_tar_open_from_file_path() {
    let root = TempDir::new("tar-path");
    let path = root.join("image.tar");
    fs::write(&path, image_tar()).expect("write tar");
    let docker = DockerRoot::open(&path).expect("open tar file");
    assert_eq!(docker.images().len(), 1);
    assert_eq!(
        docker.read_file("tar/image", "etc/a.txt"),
        Some(b"top".to_vec())
    );
}

#[test]
fn hostile_image_tar_never_panics() {
    let d1 = diff_id(0x41);
    let config_name = format!("{}.json", "cd".repeat(32));
    let hostile_layer = layer_tar(&[
        TarFile::file("../../etc/passwd", b"escaped"),
        TarFile::file("/absolute", b"absolute"),
        TarFile::file("a/../../b", b"up"),
        TarFile::file("ok.txt", b"ok"),
        TarFile::file(".wh..wh..opq", b""),
    ]);
    let bytes = tar(&[
        TarFile::file(
            "manifest.json",
            &manifest_json(&config_name, "hostile", "latest", &["layer/layer.tar"]),
        ),
        TarFile::file(
            &config_name,
            &image_config_json(&[d1.as_str()], "2024-01-01T00:00:00Z"),
        ),
        TarFile::file("layer/layer.tar", &hostile_layer),
    ]);

    let docker = DockerRoot::open_tar(&bytes).expect("open tar");
    assert_eq!(docker.read_file("hostile", "../../etc/passwd"), None);
    assert_eq!(docker.read_file("hostile", "/absolute"), None);
    assert_eq!(docker.read_file("hostile", "a/../../b"), None);
    assert_eq!(docker.read_file("hostile", "ok.txt"), Some(b"ok".to_vec()));

    // A truncated tar is an error, not a panic.
    let truncated = &bytes[..bytes.len() / 2];
    assert!(DockerRoot::open_tar(truncated).is_err());
}

#[test]
fn broken_layer_tar_hides_lower_layers() {
    let d1 = diff_id(0x51);
    let d2 = diff_id(0x52);
    let config_name = format!("{}.json", "ef".repeat(32));
    let base = layer_tar(&[TarFile::file("secret.txt", b"base")]);
    let bytes = tar(&[
        TarFile::file(
            "manifest.json",
            &manifest_json(
                &config_name,
                "broken",
                "latest",
                &["l1/layer.tar", "l2/layer.tar"],
            ),
        ),
        TarFile::file(
            &config_name,
            &image_config_json(&[d1.as_str(), d2.as_str()], "2024-01-01T00:00:00Z"),
        ),
        TarFile::file("l1/layer.tar", &base),
        TarFile::file("l2/layer.tar", b"this is not a tar archive"),
    ]);

    let docker = DockerRoot::open_tar(&bytes).expect("open tar");
    assert_eq!(docker.layers("broken").len(), 2);
    // The unreadable top layer must not expose the base layer's file.
    assert_eq!(docker.read_file("broken", "secret.txt"), None);
}

#[test]
fn open_rejects_non_docker_paths() {
    let root = TempDir::new("not-docker");
    root.write("random.txt", b"hello");
    assert!(matches!(
        DockerRoot::open(root.path()),
        Err(hexcraft::docker::DockerError::NotARoot)
    ));
    assert!(DockerRoot::open(root.join("missing")).is_err());

    let empty_tar = tar(&[]);
    assert!(matches!(
        DockerRoot::open_tar(&empty_tar),
        Err(hexcraft::docker::DockerError::NotARoot)
    ));
}
