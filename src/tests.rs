use crate::archiver::safe_join_unpack;
use crate::codec::{
    CodecId, Preset, SlabKind, classify_slab_content, compress_block, decompress_block,
};
use crate::container::{ContainerFormat, decode_file_manifest, read_manifest};
use crate::nl::{format_resolved_command, parse_natural_tokens, parse_natural_tokens_in_dir};
use crate::protocol::{
    FrameHeader, MsgType, SecurityMode, WorkerCaps, client_handshake, server_handshake,
};
use crate::resource::{NodeSpec, ThreadAlloc, load_cluster_file};
use crate::scheduler::{
    CompressParams, DecompressParams, PackParams, ScheduleMode, probe_nodes, run_compress,
    run_decompress, run_pack, run_unpack,
};
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;

struct TempTestDir(std::path::PathBuf);

impl AsRef<Path> for TempTestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::ops::Deref for TempTestDir {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TempTestDir {
    fn join<P: AsRef<Path>>(&self, path: P) -> std::path::PathBuf {
        self.0.join(path)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_test_dir(tag: &str) -> TempTestDir {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..1024 {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = base.join(format!("crushgrid_test_{}_{}_{}", tag, pid, n));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&p) {
            Ok(()) => return TempTestDir(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("failed creating temp test dir {}: {}", p.display(), e),
        }
    }
    panic!("exhausted unique temp test directory attempts for {}", tag);
}

#[test]
fn all_six_codecs_roundtrip_edge_sizes() {
    let codecs = [
        CodecId::Zstd,
        CodecId::Bzip3,
        CodecId::Ppmd,
        CodecId::Lzma2,
        CodecId::Lzma2Bcj,
        CodecId::Lz4,
    ];
    let sizes = [1usize, 12, 4096, 64_512, 102_400];

    for &codec in &codecs {
        let lvl = codec.default_level();
        for &sz in &sizes {
            // Mix structured ASCII + binary pattern
            let mut data = Vec::with_capacity(sz);
            for i in 0..sz {
                data.push(((i * 31 + (i >> 4)) & 0x7F) as u8);
            }
            let comp = compress_block(codec, lvl, &data)
                .unwrap_or_else(|e| panic!("compress failed for {:?} sz={}: {}", codec, sz, e));
            let dec = decompress_block(codec, &comp, data.len())
                .unwrap_or_else(|e| panic!("decompress failed for {:?} sz={}: {}", codec, sz, e));
            assert_eq!(data, dec, "roundtrip mismatch for {:?} sz={}", codec, sz);
        }

        // Also test high-entropy incompressible data (pseudo-random LCG)
        let mut x: u64 = 0xDEADBEEF_CAFEBABE;
        let mut rnd = vec![0u8; 70_000];
        for b in &mut rnd {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (x >> 33) as u8;
        }
        let comp = compress_block(codec, lvl, &rnd).unwrap();
        let dec = decompress_block(codec, &comp, rnd.len()).unwrap();
        assert_eq!(
            rnd, dec,
            "incompressible roundtrip mismatch for {:?}",
            codec
        );
    }
}

#[test]
fn reject_malicious_decoder_oom_headers() {
    // 1. Crafted PPMd7 header requesting 4 GiB RAM
    let mut bad_ppmd = vec![8u8]; // order 8
    bad_ppmd.extend_from_slice(&u32::MAX.to_le_bytes());
    bad_ppmd.extend_from_slice(&[0u8; 32]);
    let err = decompress_block(CodecId::Ppmd, &bad_ppmd, 1024).unwrap_err();
    assert!(
        err.to_string().contains("outside safe limit"),
        "unexpected err: {}",
        err
    );

    // 2. Crafted PPMd7 invalid order 99
    let mut bad_order = vec![99u8];
    bad_order.extend_from_slice(&(1024 * 1024u32).to_le_bytes());
    bad_order.extend_from_slice(&[0u8; 32]);
    assert!(decompress_block(CodecId::Ppmd, &bad_order, 1024).is_err());

    // 3. Crafted Bzip3 header declaring 511 MiB block size
    let mut bad_bz3 = b"BZ3v1".to_vec();
    bad_bz3.extend_from_slice(&(511 * 1024 * 1024u32).to_le_bytes());
    bad_bz3.extend_from_slice(&[0u8; 32]);
    let err = decompress_block(CodecId::Bzip3, &bad_bz3, 1024).unwrap_err();
    assert!(
        err.to_string().contains("exceeds hard safety limit"),
        "unexpected err: {}",
        err
    );

    // 4. Crafted LZ4 size-prepended header declaring 4 GiB uncompressed output
    let mut bad_lz4 = u32::MAX.to_le_bytes().to_vec();
    bad_lz4.extend_from_slice(&[0u8; 32]);
    assert!(decompress_block(CodecId::Lz4, &bad_lz4, 1024).is_err());

    // 5. Crafted .sqz manifest claiming 500 GiB uncompressed size
    let mut bad_manifest = (500u64 * 1024 * 1024 * 1024).to_le_bytes().to_vec();
    bad_manifest.extend_from_slice(&[0u8; 32]);
    assert!(decode_file_manifest(&bad_manifest).is_err());
}

#[test]
fn utf8_and_executable_content_classification() {
    // Multilingual UTF-8 prose (French + Arabic + CJK) must classify as Text!
    let utf8_text = "Bonjour résumé naïve 日本語テスト مرحبا بالعالم hello world\n".repeat(100);
    assert_eq!(classify_slab_content(utf8_text.as_bytes()), SlabKind::Text);

    // ELF magic must classify as Executable
    let mut elf = vec![0x7F, b'E', b'L', b'F'];
    elf.extend_from_slice(&[0u8; 256]);
    assert_eq!(classify_slab_content(&elf), SlabKind::Executable);
}

#[test]
fn path_traversal_blocked_on_unpack() {
    let root = Path::new("/tmp/safe_dest");
    assert!(safe_join_unpack(root, "subdir/file.txt").is_ok());
    assert!(safe_join_unpack(root, "../escape.txt").is_err());
    #[cfg(windows)]
    {
        assert!(safe_join_unpack(root, "..\\escape.txt").is_err());
        assert!(safe_join_unpack(root, "a\\b").is_err());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(safe_join_unpack(root, "a\\b").unwrap(), root.join("a\\b"));
        assert_eq!(
            safe_join_unpack(root, "..\\escape.txt").unwrap(),
            root.join("..\\escape.txt")
        );
    }
    assert!(safe_join_unpack(root, "a\\0b".replace("\\0", "\0").as_str()).is_err());
    assert!(safe_join_unpack(root, "a/../../escape.txt").is_err());
    assert!(safe_join_unpack(root, "/etc/passwd").is_err());
}

#[test]
fn sqz_v3_multicodec_pack_unpack_and_zst_roundtrip() {
    let dir = temp_test_dir("pack_roundtrip");
    let src = dir.join("src");
    fs::create_dir_all(src.join("nested")).unwrap();

    // Compressible UTF-8 text (>132 KiB) and exact-block-aligned compressible x86 ELF (128 KiB) so
    // the single packed archive exercises BOTH Lzma2Bcj (Slab 0) and Bzip3 (Slab 1) cleanly.
    let text = "fn main() { println!(\"hello UTF-8 café 日本語\"); }\n".repeat(4000);
    fs::write(src.join("main.rs"), &text).unwrap();
    fs::write(src.join("nested/copy.rs"), &text).unwrap();

    let mut fake_elf = Vec::with_capacity(128 * 1024);
    let x86_stub = [
        0x55u8, 0x48, 0x89, 0xE5, 0xE8, 0x12, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x10, 0x5D, 0xC3,
        0x90,
    ];
    while fake_elf.len() < 128 * 1024 {
        fake_elf.extend_from_slice(&x86_stub);
    }
    fake_elf[..4].copy_from_slice(b"\x7FELF");
    fs::write(src.join("app.elf"), &fake_elf).unwrap();

    let mut x: u64 = 123456789;
    let mut rnd = vec![0u8; 150_000];
    for b in &mut rnd {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (x >> 33) as u8;
    }
    fs::write(src.join("random.bin"), &rnd).unwrap();

    let arc = dir.join("out.sqz");
    let restored = dir.join("restored");
    let probed = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);

    run_pack(PackParams {
        source_dir: &src,
        output_path: &arc,
        allow_overwrite: true,
        excludes: &[],
        codec: CodecId::Lzma2,
        level: 6,
        explicit_level: None,
        preset: Preset::Small,
        auto_codec: true,
        block_size: Some(128 * 1024),
        mem_limit_bytes: 256 * 1024 * 1024,
        security: SecurityMode::Aead,
        schedule: ScheduleMode::LocalOnly,
        wire_codec: crate::protocol::WireCodec::Auto,
        hedge: false,
        dedup: true,
        entropy_bypass: true,
        token: "",
        nodes: &probed,
        quiet: true,
    })
    .unwrap();

    let mut f = fs::File::open(&arc).unwrap();
    let manifest = read_manifest(&mut f).unwrap();
    assert_eq!(manifest.format, ContainerFormat::Sqz);
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.slab_codec == CodecId::Bzip3),
        "expected at least one Bzip3 slab entry"
    );
    assert!(
        manifest
            .entries
            .iter()
            .any(|e| e.slab_codec == CodecId::Lzma2Bcj),
        "expected at least one Lzma2Bcj slab entry"
    );

    run_unpack(DecompressParams {
        input_path: &arc,
        output_path: &restored,
        allow_overwrite: true,
        mem_limit_bytes: 256 * 1024 * 1024,
        security: SecurityMode::Aead,
        schedule: ScheduleMode::LocalOnly,
        wire_codec: crate::protocol::WireCodec::Auto,
        hedge: false,
        verify: true,
        token: "",
        nodes: &probed,
        quiet: true,
    })
    .unwrap();

    assert_eq!(
        fs::read(src.join("main.rs")).unwrap(),
        fs::read(restored.join("main.rs")).unwrap()
    );
    assert_eq!(
        fs::read(src.join("nested/copy.rs")).unwrap(),
        fs::read(restored.join("nested/copy.rs")).unwrap()
    );
    assert_eq!(
        fs::read(src.join("app.elf")).unwrap(),
        fs::read(restored.join("app.elf")).unwrap()
    );
    assert_eq!(
        fs::read(src.join("random.bin")).unwrap(),
        fs::read(restored.join("random.bin")).unwrap()
    );

    // Also verify single-file .zst seekable compress/decompress
    let zst_arc = dir.join("main.rs.zst");
    let zst_out = dir.join("main_restored.rs");
    run_compress(CompressParams {
        input_path: &src.join("main.rs"),
        output_path: &zst_arc,
        allow_overwrite: true,
        codec: CodecId::Zstd,
        level: 6,
        explicit_level: None,
        preset: Preset::Balanced,
        auto_codec: false,
        format: ContainerFormat::ZstdSeekable,
        block_size: Some(64 * 1024),
        mem_limit_bytes: 128 * 1024 * 1024,
        security: SecurityMode::Aead,
        schedule: ScheduleMode::LocalOnly,
        wire_codec: crate::protocol::WireCodec::Auto,
        hedge: false,
        dedup: false,
        entropy_bypass: false,
        token: "",
        nodes: &probed,
        quiet: true,
    })
    .unwrap();
    run_decompress(DecompressParams {
        input_path: &zst_arc,
        output_path: &zst_out,
        allow_overwrite: true,
        mem_limit_bytes: 128 * 1024 * 1024,
        security: SecurityMode::Aead,
        schedule: ScheduleMode::LocalOnly,
        wire_codec: crate::protocol::WireCodec::Auto,
        hedge: false,
        verify: true,
        token: "",
        nodes: &probed,
        quiet: true,
    })
    .unwrap();
    assert_eq!(
        fs::read(src.join("main.rs")).unwrap(),
        fs::read(&zst_out).unwrap()
    );
}

#[test]
fn natural_language_parser_all_cases() {
    // Use a test-controlled empty directory so `./logs` classification never depends on checkout CWD.
    let nl_cwd = temp_test_dir("nl_parser_cwd");
    let parse1 =
        |s: &str| crate::nl::parse_natural_tokens_in_dir(&[s.to_string()], &nl_cwd).unwrap();

    // Quick-start example from `-h` & README: must NOT emit `-o possible`!
    let r = parse1("compress ./logs as small as possible");
    assert_eq!(r, vec!["pack", "./logs", "--preset", "max"]);

    // Must NOT emit `-o maximum`!
    let r = parse1("compress ./my_dir to maximum");
    assert_eq!(r, vec!["pack", "./my_dir", "--preset", "max"]);

    // Filename containing trigger keyword (`audit.log`) must NOT route to `doctor` (CWD-independent fixture)
    let nl_dir = temp_test_dir("nl_audit_fixture");
    fs::write(nl_dir.join("audit.log"), b"log-entry\n").unwrap();
    let r =
        crate::nl::parse_natural_tokens_in_dir(&["compress audit.log".into()], &nl_dir).unwrap();
    assert_eq!(r, vec!["compress", "audit.log"]);

    // `"big ram"` must NOT become `--mem-limit BIG`!
    let r = parse1("compress ./logs using big ram");
    assert!(!r.contains(&"--mem-limit".to_string()), "got {:?}", r);

    // Valid GiB memory + percentage CPU + locally
    let r = parse1("compress ./logs using 50% cpu and 2GiB ram locally");
    assert_eq!(
        r,
        vec![
            "pack",
            "./logs",
            "--mem-limit",
            "2GIB",
            "--local-threads",
            "50%",
            "--local"
        ]
    );

    // Explicit `decompress foo.sqz` routes to `decompress` (single-file safe)
    let r = parse1("decompress foo.sqz into foo.bin");
    assert_eq!(r, vec!["decompress", "foo.sqz", "-o", "foo.bin"]);

    // `extract backup.sqz` routes to `unpack`
    let r = parse1("extract backup.sqz into ./restored");
    assert_eq!(r, vec!["unpack", "backup.sqz", "-o", "./restored"]);

    // Quoted Windows path with spaces preserved cleanly!
    let r = parse1(
        "compress \"D:\\my folder\\data\" as small as possible into \"D:\\out dir\\backup.sqz\"",
    );
    assert_eq!(
        r,
        vec![
            "pack",
            "D:\\my folder\\data",
            "-o",
            "D:\\out dir\\backup.sqz",
            "--preset",
            "max"
        ]
    );
    assert!(format_resolved_command(&r).contains("'D:\\my folder\\data'"));

    // Worker with percentage CPU resolves cleanly to integer `--max-threads`
    let r = parse1("start worker using 50% cpu and 4G ram");
    assert_eq!(r[0], "worker");
    assert!(r.contains(&"--max-threads".to_string()));
    assert!(r.contains(&"--max-mem".to_string()));
}

#[test]
fn protocol_post_auth_caps_and_wrong_token_rejection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let caps = WorkerCaps {
        hostname: "secret-host".into(),
        os_arch: "linux/x86_64".into(),
        cpu_brand: "TestCPU".into(),
        total_threads: 16,
        max_threads: 8,
        avail_mem_mb: 8192,
        max_mem_mb: 4096,
    };

    // 1. Valid handshake + AEAD round-trip
    let caps_c = caps.clone();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let (mut c, _, _, _) =
            server_handshake(&mut s, "StrongSecretToken123!", false, &caps_c).unwrap();
        let mut buf = Vec::new();
        let hdr = c.read_frame_into(&mut s, &mut buf, 1024 * 1024).unwrap();
        assert_eq!(hdr.msg_type, MsgType::ProbeReq);
        assert_eq!(&buf, b"hello-aead");
    });

    let mut cli = TcpStream::connect(addr).unwrap();
    let (mut c, got_caps) = client_handshake(
        &mut cli,
        "StrongSecretToken123!",
        SecurityMode::Aead,
        0,
        4,
        1024,
    )
    .unwrap();
    assert_eq!(got_caps.hostname, "secret-host");
    assert_eq!(got_caps.max_threads, 8);
    let mut payload = b"hello-aead".to_vec();
    c.write_frame(
        &mut cli,
        FrameHeader {
            msg_type: MsgType::ProbeReq,
            codec: 0,
            level: 0,
            flags: 0,
            chunk_id: 1,
            orig_len: 10,
            payload_len: 10,
            xxh3: 0,
        },
        &mut payload,
    )
    .unwrap();
    srv.join().unwrap();

    // 2. Wrong token must fail on client when verifying server MAC (server-side token rejection is verified in case 3 below)
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let caps2 = caps.clone();
    let srv2 = thread::spawn(move || {
        let (mut s, _) = listener2.accept().unwrap();
        server_handshake(&mut s, "StrongSecretToken123!", false, &caps2).map(|_| ())
    });
    let mut cli2 = TcpStream::connect(addr2).unwrap();
    let res = client_handshake(
        &mut cli2,
        "WrongToken999999!",
        SecurityMode::Aead,
        0,
        4,
        1024,
    );
    let err2 = match res {
        Ok(_) => panic!("client_handshake must reject mismatched server MAC"),
        Err(e) => e,
    };
    let err2_msg = format!("{:#}", err2);
    assert!(
        err2_msg.contains("worker authentication failed (mismatched --token or MITM)"),
        "expected client-side server MAC diagnostic, got: {}",
        err2_msg
    );
    drop(cli2);
    let _ = srv2.join().unwrap();

    // 3. Forged AuthClient MAC must be rejected by server with Error and zero WorkerCaps/AuthOk bytes
    let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let caps3 = caps.clone();
    let srv3 = thread::spawn(move || {
        let (mut s, _) = listener3.accept().unwrap();
        server_handshake(&mut s, "StrongSecretToken123!", false, &caps3).map(|_| ())
    });
    {
        use crate::protocol::{FrameHeader, MsgType, StreamCipher};
        let mut raw_cli = TcpStream::connect(addr3).unwrap();
        let mut plain = StreamCipher::new([0u8; 32], SecurityMode::AuthOnly, 0, true);
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x11u8; 32]);
        hello.push(SecurityMode::Aead.as_u8());
        hello.extend_from_slice(&0u16.to_le_bytes());
        hello.extend_from_slice(&4u16.to_le_bytes());
        hello.extend_from_slice(&1024u32.to_le_bytes());
        plain
            .write_frame(
                &mut raw_cli,
                FrameHeader {
                    msg_type: MsgType::HelloClient,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: 0,
                    payload_len: hello.len() as u32,
                    xxh3: 0,
                },
                &mut hello,
            )
            .unwrap();
        let mut hs_buf = Vec::new();
        let hs_hdr = plain
            .read_frame_into(&mut raw_cli, &mut hs_buf, 4096)
            .unwrap();
        assert_eq!(hs_hdr.msg_type, MsgType::HelloServer);
        assert_eq!(
            hs_buf.len(),
            64,
            "Pass-21 #5: HelloServer MUST be exactly 64 bytes (32B server nonce + 32B server MAC) with no pre-auth capability fields"
        );
        assert!(
            !hs_buf
                .windows(caps.hostname.len())
                .any(|w| w == caps.hostname.as_bytes()),
            "HelloServer must never include WorkerCaps before authentication"
        );
        let mut bogus_mac = vec![0xEEu8; 32];
        plain
            .write_frame(
                &mut raw_cli,
                FrameHeader {
                    msg_type: MsgType::AuthClient,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: 0,
                    payload_len: 32,
                    xxh3: 0,
                },
                &mut bogus_mac,
            )
            .unwrap();
        let mut resp_buf = Vec::new();
        let resp_hdr = plain
            .read_frame_into(&mut raw_cli, &mut resp_buf, 4096)
            .unwrap();
        assert_eq!(resp_hdr.msg_type, MsgType::Error);
        assert!(
            String::from_utf8_lossy(&resp_buf).contains("authentication failed"),
            "unexpected auth rejection payload: {:?}",
            String::from_utf8_lossy(&resp_buf)
        );
        // Server must close immediately after Error without sending AuthOk, Capabilities, or any trailing bytes.
        raw_cli
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut eof_probe = [0u8; 1];
        let n = std::io::Read::read(&mut raw_cli, &mut eof_probe)
            .expect("expected clean EOF immediately after auth rejection Error frame");
        assert_eq!(
            n, 0,
            "server sent unexpected extra byte after Error frame: {:?}",
            eof_probe
        );
    }
    let srv3_err = format!("{:#}", srv3.join().unwrap().unwrap_err());
    assert!(
        srv3_err.contains("client auth MAC mismatch"),
        "expected server MAC mismatch rejection, got: {}",
        srv3_err
    );
}

#[test]
fn protocol_established_aead_frame_tamper_rejection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let caps = WorkerCaps {
        hostname: "aead-node".into(),
        os_arch: "linux/x86_64".into(),
        cpu_brand: "TestCPU".into(),
        total_threads: 8,
        max_threads: 8,
        avail_mem_mb: 4096,
        max_mem_mb: 2048,
    };
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let (srv_cipher, _, _, _) =
            server_handshake(&mut s, "StrongSecretToken123!", false, &caps).unwrap();
        srv_cipher
    });
    let mut cli = TcpStream::connect(addr).unwrap();
    let (mut cli_cipher, _) = client_handshake(
        &mut cli,
        "StrongSecretToken123!",
        SecurityMode::Aead,
        0,
        4,
        1024,
    )
    .unwrap();
    let mut srv_cipher = srv.join().unwrap();

    let mut wire = Vec::new();
    let mut payload = b"authentic-frame".to_vec();
    cli_cipher
        .write_frame(
            &mut wire,
            FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 7,
                orig_len: 15,
                payload_len: 15,
                xxh3: 0,
            },
            &mut payload,
        )
        .unwrap();
    let mut srv_cipher_ok = srv_cipher.clone();
    let mut ok_cursor = std::io::Cursor::new(&wire);
    let mut decoded_ok = Vec::new();
    srv_cipher_ok
        .read_frame_into(&mut ok_cursor, &mut decoded_ok, 1024 * 1024)
        .expect("unmodified AEAD frame MUST decode before testing tamper rejection");
    assert_eq!(decoded_ok, b"authentic-frame");

    let mut tampered = wire.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    let mut cursor = std::io::Cursor::new(&tampered);
    let mut decoded = Vec::new();
    assert!(
        srv_cipher
            .read_frame_into(&mut cursor, &mut decoded, 1024 * 1024)
            .is_err(),
        "tampered AEAD frame MUST be rejected"
    );
}

#[test]
fn cluster_config_quoted_hash_and_local_override() {
    let dir = temp_test_dir("cfg_parse");
    let cfg_path = dir.join("cluster.conf");
    fs::write(
        &cfg_path,
        "token = \"my#secret#token#1234\" # trailing comment\nsecurity = aead\nnode = local:threads=50%,mem=1G\n",
    )
    .unwrap();

    let cfg = load_cluster_file(&cfg_path).unwrap();
    assert_eq!(cfg.token.as_deref(), Some("my#secret#token#1234"));
    assert_eq!(cfg.nodes.len(), 1);

    // Verify `--local` preserves explicit `--node local:threads=50%`
    let rc = crate::resolve_cluster(
        None,
        true,
        &["local:threads=50%".to_string()],
        None,
        "",
        None,
        None,
        None,
        None,
        None,
        2,
    )
    .unwrap();
    assert_eq!(rc.specs.len(), 1);
    assert!(rc.specs[0].is_local);
    assert!(matches!(rc.specs[0].threads, ThreadAlloc::Percent(50)));

    // Verify `--local-threads` preserves saved remote cluster nodes without disabling cluster config
    let remote_cfg = dir.join("cluster_keep_remote.conf");
    fs::write(
        &remote_cfg,
        "token = StrongSharedClusterSecret99\nnode = local:threads=auto\nnode = 192.168.1.40:7878:threads=max\n",
    )
    .unwrap();
    let rc_keep = crate::resolve_cluster(
        Some(&remote_cfg),
        false,
        &[],
        None,
        "",
        None,
        None,
        None,
        None,
        Some("50%"),
        2,
    )
    .unwrap();
    assert_eq!(rc_keep.specs.len(), 2);
    assert!(rc_keep.specs.iter().any(|s| !s.is_local));
    assert!(matches!(
        rc_keep.specs.iter().find(|s| s.is_local).unwrap().threads,
        ThreadAlloc::Percent(50)
    ));
}

#[test]
fn reject_corrupted_manifest_huge_entry_count() {
    use crate::container::decode_file_manifest;
    let payload = u64::MAX.to_le_bytes();
    let comp = compress_block(CodecId::Zstd, 3, &payload).unwrap();
    let mut blob = Vec::with_capacity(8 + comp.len());
    blob.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    blob.extend_from_slice(&comp);
    let err = decode_file_manifest(&blob).unwrap_err();
    assert!(
        err.to_string().contains("exceeds payload capacity"),
        "got {}",
        err
    );
}

#[test]
fn security_bounds_quotes_budget_and_cli_regressions() {
    use crate::archiver::MultiFileUnpacker;
    use crate::container::{PackedFileEntry, validate_file_manifest_size};
    use crate::pool::ByteBudget;
    use crate::resource::{
        NodeSpec, discover_cluster_config_candidates, format_shell_path, parse_whoami_user_sid,
        validate_cluster_config, validate_cluster_config_with_env, write_private_file_atomic,
    };

    let dir = temp_test_dir("regressions");

    // 1) MultiFileUnpacker::prepare rejects spans exceeding manifest total_orig_size & manifest budget enforcement
    let bad_entry = PackedFileEntry {
        rel_path: "huge.bin".into(),
        is_dir: false,
        size: 1024 * 1024,
        stream_offset: 0,
        mtime_secs: 0,
    };
    let unpack_res = MultiFileUnpacker::prepare(&dir.join("out_bad"), &[bad_entry], 512, true);
    assert!(unpack_res.is_err(), "oversized file span MUST be rejected");

    let big_paths = PackedFileEntry {
        rel_path: "x".repeat(crate::container::MAX_MANIFEST_UNCOMPRESSED_BYTES),
        is_dir: false,
        size: 1,
        stream_offset: 0,
        mtime_secs: 0,
    };
    assert!(validate_file_manifest_size(&[big_paths]).is_err());

    // 2) Bounded decoder rejects LZMA2 & Bzip3 output exceeding expected_orig_len AND corrupted Bzip3 block headers (zero panic!)
    let big = b"A".repeat(4096);
    for cid in [CodecId::Lzma2, CodecId::Bzip3] {
        let comp = compress_block(cid, 1, &big).unwrap();
        let err = decompress_block(cid, &comp, 16).unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "got {}", err);
    }
    for bad_new in [i32::MAX, -1i32] {
        let mut crafted = Vec::new();
        crafted.extend_from_slice(b"BZ3v1");
        crafted.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        crafted.extend_from_slice(&bad_new.to_le_bytes());
        crafted.extend_from_slice(&1i32.to_le_bytes());
        assert!(
            decompress_block(CodecId::Bzip3, &crafted, 1).is_err(),
            "crafted Bzip3 new_size={} MUST return Err instead of panicking",
            bad_new
        );
    }

    // 3) ByteBudget::cancel unblocks waiting acquirer cleanly (synchronized without sleep timing)
    let budget = ByteBudget::new(100);
    let _hold = budget.acquire(100).unwrap();
    let b2 = budget.clone();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let waiter = thread::spawn(move || {
        let got_none = b2.acquire(50).is_none();
        let _ = tx.send(got_none);
    });
    assert!(
        budget.wait_until_waiting(1, std::time::Duration::from_secs(2)),
        "waiter must enter ByteBudget wait loop"
    );
    budget.cancel();
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("waiter timed out after cancel"),
        "cancelled ByteBudget MUST wake acquirer with None"
    );
    waiter.join().unwrap();

    // 4) NL: unterminated quotes, literal `into local`, `probe --local`, verb collision, and POSIX quoting
    assert!(parse_natural_tokens(&["compress \"./report.bin".into()]).is_err());
    let local_out = parse_natural_tokens(&["decompress report.sqz into local".into()]).unwrap();
    assert_eq!(local_out, vec!["decompress", "report.sqz", "-o", "local"]);
    let probe_local = parse_natural_tokens(&["check cluster nodes locally".into()]).unwrap();
    assert_eq!(probe_local, vec!["probe", "--local"]);
    let quoted = format_resolved_command(&["pack".into(), "report's.log".into()]);
    assert_eq!(quoted, "pack 'report'\\''s.log'");

    // Verb file in target directory must not hijack explicit operand
    let sub_cwd = dir.join("verb_cwd");
    fs::create_dir_all(&sub_cwd).unwrap();
    fs::write(sub_cwd.join("compress"), b"dummy").unwrap();
    fs::write(sub_cwd.join("fast"), b"decoy").unwrap();
    fs::create_dir_all(sub_cwd.join("logs")).unwrap();
    let verb_tokens =
        parse_natural_tokens_in_dir(&["compress ./report.bin".into()], &sub_cwd).unwrap();
    let self_named = parse_natural_tokens_in_dir(&["compress compress".into()], &sub_cwd).unwrap();
    let fast_vs_logs =
        parse_natural_tokens_in_dir(&["fast backup of ./logs using 50% cpu".into()], &sub_cwd)
            .unwrap();
    assert_eq!(verb_tokens[0], "compress");
    assert_eq!(verb_tokens[1], "./report.bin");
    assert_eq!(self_named[0], "compress");
    assert_eq!(self_named[1], "compress");
    assert_eq!(fast_vs_logs[0], "pack");
    assert_eq!(fast_vs_logs[1], "./logs");
    assert!(
        fast_vs_logs.contains(&"--preset".to_string())
            && fast_vs_logs.contains(&"fast".to_string())
    );

    let joined_quote = parse_natural_tokens(&["compress \"./logs\"/audit.log".into()]).unwrap();
    assert_eq!(joined_quote[1], "./logs/audit.log");
    let to_bare = parse_natural_tokens(&["extract backup.sqz to restored".into()]).unwrap();
    assert_eq!(to_bare, vec!["unpack", "backup.sqz", "-o", "restored"]);

    // 5) Config validation + remote token + out-of-range port + PowerShell quoting + atomic non-force write
    let cfg_path = dir.join("quoted.conf");
    fs::write(&cfg_path, "token = \"'abc'\" # comment\nsecurity = typo\n").unwrap();
    let parsed_cfg = load_cluster_file(&cfg_path).unwrap();
    assert_eq!(parsed_cfg.token.as_deref(), Some("abc"));
    assert!(validate_cluster_config(&parsed_cfg).is_err());

    let cfg_v2_path = dir.join("quoted_v2.conf");
    fs::write(
        &cfg_v2_path,
        "# crushgrid-config-format: 2\ntoken = \"'abc'\" # comment\nsecurity = typo\n",
    )
    .unwrap();
    let parsed_v2_cfg = load_cluster_file(&cfg_v2_path).unwrap();
    assert_eq!(parsed_v2_cfg.token.as_deref(), Some("'abc'"));
    assert!(validate_cluster_config(&parsed_v2_cfg).is_err());

    fs::write(&cfg_path, "node = 192.168.1.40:7878\n").unwrap();
    let remote_no_tok = load_cluster_file(&cfg_path).unwrap();
    assert!(validate_cluster_config_with_env(&remote_no_tok, None).is_err());
    assert!(validate_cluster_config_with_env(&remote_no_tok, Some("short")).is_err());
    assert!(validate_cluster_config_with_env(&remote_no_tok, Some("envtoken_12345")).is_ok());

    fs::write(&cfg_path, "token = abc\nnode = 192.168.1.40:7878\n").unwrap();
    let short_file_tok = load_cluster_file(&cfg_path).unwrap();
    assert!(validate_cluster_config_with_env(&short_file_tok, None).is_err());
    assert!(validate_cluster_config_with_env(&short_file_tok, Some("short")).is_err());
    assert!(
        validate_cluster_config_with_env(&short_file_tok, Some("valid_override_token")).is_ok()
    );

    assert!(NodeSpec::parse("192.168.1.40:99999").is_err());
    assert!(NodeSpec::parse("192.168.1.40:0").is_err());
    assert!(NodeSpec::parse("[]:7878").is_err());
    assert_eq!(NodeSpec::parse("[::1]:7878").unwrap().target, "[::1]:7878");
    assert_eq!(
        format_shell_path(Path::new(r"C:\Users\O'Neil\cluster.conf"), true),
        r"'C:\Users\O''Neil\cluster.conf'"
    );
    assert_eq!(
        parse_whoami_user_sid(r#""HOST\alice","S-1-5-21-1000-2000-3000-1001""#).unwrap(),
        "S-1-5-21-1000-2000-3000-1001"
    );

    let cands = discover_cluster_config_candidates(
        Some("rel_appdata"),
        Some("./rel_xdg"),
        Some("rel_home"),
        false,
    );
    assert!(
        cands.is_empty(),
        "relative env base paths MUST be ignored: {:?}",
        cands
    );

    let sec_cfg = dir.join("secret.conf");
    write_private_file_atomic(&sec_cfg, b"first-secret", false).unwrap();
    assert!(write_private_file_atomic(&sec_cfg, b"clobber", false).is_err());
    assert_eq!(fs::read(&sec_cfg).unwrap(), b"first-secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sec_cfg, fs::Permissions::from_mode(0o644)).unwrap();
    }
    write_private_file_atomic(&sec_cfg, b"new-secret-config", true).unwrap();
    assert_eq!(fs::read(&sec_cfg).unwrap(), b"new-secret-config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sec_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 6) Implicit decompress overwrite protection & dot-stem rejection
    let arc_in = dir.join("existing.bin.sqz");
    let target_bin = dir.join("existing.bin");
    fs::write(&target_bin, b"precious").unwrap();
    assert!(crate::resolve_implicit_decompress_output(&arc_in, None).is_err());
    assert_eq!(
        crate::resolve_implicit_decompress_output(&arc_in, Some(target_bin.clone())).unwrap(),
        target_bin
    );
    assert!(crate::default_extract_output(Path::new("backups/...sqz"), true).is_err());
    assert!(crate::default_extract_output(Path::new("backups/..sqz"), true).is_err());

    // 7) Unix symlinked-ancestor protection & no-overwrite enforcement during unpack
    #[cfg(unix)]
    {
        let dest_root = dir.join("sym_unpack");
        let outside = dir.join("outside_victim.txt");
        fs::create_dir_all(dest_root.clone()).unwrap();
        fs::write(&outside, b"KEEP_ME").unwrap();
        std::os::unix::fs::symlink(&dir, dest_root.join("esc")).unwrap();
        let entries = vec![PackedFileEntry {
            rel_path: "esc/outside_victim.txt".into(),
            is_dir: false,
            size: 4,
            stream_offset: 0,
            mtime_secs: 0,
        }];
        assert!(
            MultiFileUnpacker::prepare(&dest_root, &entries, 4, true).is_err(),
            "symlinked ancestor outside dest_root MUST be refused"
        );
        assert_eq!(fs::read(&outside).unwrap(), b"KEEP_ME");

        // Implicit unpack (!allow_overwrite) must refuse existing file
        let dest_im = dir.join("impl_unpack");
        fs::create_dir_all(&dest_im).unwrap();
        fs::write(dest_im.join("keep.txt"), b"original").unwrap();
        let ex_entries = vec![PackedFileEntry {
            rel_path: "keep.txt".into(),
            is_dir: false,
            size: 3,
            stream_offset: 0,
            mtime_secs: 0,
        }];
        assert!(MultiFileUnpacker::prepare(&dest_im, &ex_entries, 3, false).is_err());
        assert_eq!(fs::read(dest_im.join("keep.txt")).unwrap(), b"original");
    }

    // 8) Corrupted raw slab with comp_len != orig_len must reach raw check and fail extraction
    {
        use crate::container::{
            CHUNK_FLAG_RAW_STORED, ChunkIndexEntry, SQZ_HEADER_LEN, finalize_sqz,
        };
        let bad_raw_sqz = dir.join("bad_raw.sqz");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .read(true)
            .create(true)
            .truncate(true)
            .open(&bad_raw_sqz)
            .unwrap();
        use std::io::Write as _;
        f.write_all(&[0u8; SQZ_HEADER_LEN]).unwrap();
        f.write_all(b"AB").unwrap();
        let entry = ChunkIndexEntry {
            chunk_id: 0,
            comp_offset: SQZ_HEADER_LEN as u64,
            comp_len: 2,
            orig_offset: 0,
            orig_len: 1,
            xxh3_64: 0,
            chunk_flags: CHUNK_FLAG_RAW_STORED,
            slab_codec: CodecId::Raw,
        };
        finalize_sqz(&mut f, CodecId::Raw, 0, 4096, 1, [0u8; 32], &[entry], &[]).unwrap();
        drop(f);
        let probed = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        let bad_out = dir.join("bad_raw_out.bin");
        let err = run_decompress(DecompressParams {
            input_path: &bad_raw_sqz,
            output_path: &bad_out,
            allow_overwrite: true,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            verify: false,
            token: "",
            nodes: &probed,
            quiet: true,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("stored length 2 does not match orig_len 1"),
            "unexpected error: {}",
            err
        );
    }

    // 9) Pass-3 security & integrity regressions
    {
        use crate::archiver::MultiFileUnpacker;
        use crate::codec::pick_auto_slab_codec;
        use crate::container::{
            MAX_MANIFEST_STORED_BYTES, MAX_MANIFEST_UNCOMPRESSED_BYTES, PackedFileEntry,
            SQZ_FOOTER_MAGIC, SQZ_HEADER_LEN, SQZ_HEADER_MAGIC,
        };

        // PPMd trailing stream truncation/overrun check
        let ppmd_big = compress_block(CodecId::Ppmd, 6, &vec![b'A'; 4096]).unwrap();
        assert!(decompress_block(CodecId::Ppmd, &ppmd_big, 16).is_err());

        // Bzip3 combined working memory ceiling check (>32 MiB rejected before decoder init; <=32 MiB legacy supported)
        let mut fake_bz3 = Vec::from(*b"BZ3v1");
        fake_bz3.extend_from_slice(&(33i32 * 1024 * 1024).to_le_bytes());
        let bz3_err = format!(
            "{:#}",
            decompress_block(CodecId::Bzip3, &fake_bz3, 16).unwrap_err()
        );
        assert!(
            bz3_err.contains("working memory"),
            "expected bzip3 working memory gate error, got: {}",
            bz3_err
        );

        // Stored manifest ceiling exceeds raw cap (handles incompressible near-limit framing)
        const {
            assert!(MAX_MANIFEST_STORED_BYTES > MAX_MANIFEST_UNCOMPRESSED_BYTES);
        }

        // Sparse seek table RAM cap enforced before allocating huge seek table
        let sparse_sqz = dir.join("sparse_table.sqz");
        {
            use std::io::Write as _;
            let mut f = fs::File::create(&sparse_sqz).unwrap();
            let fake_chunks: u64 = 10_000_000; // ~760 MiB raw+parsed > 256 MiB cap
            let mut hdr = [0u8; SQZ_HEADER_LEN];
            hdr[0..4].copy_from_slice(&SQZ_HEADER_MAGIC);
            hdr[4] = 3;
            hdr[5] = CodecId::Raw as u8;
            hdr[20..28].copy_from_slice(&fake_chunks.to_le_bytes());
            f.write_all(&hdr).unwrap();
            f.write_all(&(SQZ_HEADER_LEN as u64).to_le_bytes()).unwrap();
            f.write_all(&fake_chunks.to_le_bytes()).unwrap();
            f.write_all(&SQZ_FOOTER_MAGIC).unwrap();
        }
        let mut sf = fs::File::open(&sparse_sqz).unwrap();
        let sparse_err = format!("{:#}", read_manifest(&mut sf).unwrap_err());
        assert!(
            sparse_err.contains("seek table metadata") && sparse_err.contains("MiB cap"),
            "expected seek-table RAM cap error, got: {}",
            sparse_err
        );

        // Unpacker preflight validates all spans/overlaps/duplicates BEFORE truncating earlier existing files
        let pre_dir = dir.join("preflight_dest");
        fs::create_dir_all(&pre_dir).unwrap();
        fs::write(pre_dir.join("keep.txt"), b"must_stay_intact").unwrap();
        let bad_later_span = vec![
            PackedFileEntry {
                rel_path: "keep.txt".into(),
                stream_offset: 0,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "oob.txt".into(),
                stream_offset: 4,
                size: 99,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        assert!(MultiFileUnpacker::prepare(&pre_dir, &bad_later_span, 10, true).is_err());
        assert_eq!(
            fs::read(pre_dir.join("keep.txt")).unwrap(),
            b"must_stay_intact"
        );

        // Overlapping spans and duplicate paths rejected before touching files
        let overlap_entries = vec![
            PackedFileEntry {
                rel_path: "a.bin".into(),
                stream_offset: 0,
                size: 8,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "b.bin".into(),
                stream_offset: 1,
                size: 1,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        assert!(MultiFileUnpacker::prepare(&pre_dir, &overlap_entries, 10, true).is_err());

        let dup_entries = vec![
            PackedFileEntry {
                rel_path: "dup.txt".into(),
                stream_offset: 0,
                size: 2,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "./dup.txt".into(),
                stream_offset: 2,
                size: 2,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        let dup_err = MultiFileUnpacker::prepare(&pre_dir, &dup_entries, 4, true)
            .err()
            .expect("duplicate normalized path must be rejected");
        assert!(
            format!("{:#}", dup_err)
                .to_ascii_lowercase()
                .contains("duplicate"),
            "expected duplicate-path diagnostic, got: {:#}",
            dup_err
        );
        // Passing control: distinct paths covering the exact same 4-byte span [0..2, 2..4]
        let ok_distinct_entries = vec![
            PackedFileEntry {
                rel_path: "distinct_a.txt".into(),
                stream_offset: 0,
                size: 2,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "distinct_b.txt".into(),
                stream_offset: 2,
                size: 2,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        assert!(MultiFileUnpacker::prepare(&pre_dir, &ok_distinct_entries, 4, true).is_ok());

        #[cfg(unix)]
        {
            let outside = dir.join("outside_secret.txt");
            fs::write(&outside, b"do_not_truncate").unwrap();
            let ow_dir = dir.join("ow_hardlink");
            fs::create_dir_all(&ow_dir).unwrap();
            fs::hard_link(&outside, ow_dir.join("member.txt")).unwrap();
            let entries = vec![PackedFileEntry {
                rel_path: "member.txt".into(),
                stream_offset: 0,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            }];
            let mut unpacker = MultiFileUnpacker::prepare(&ow_dir, &entries, 4, true).unwrap();
            unpacker.write_slab(0, b"NEW!").unwrap();
            // Original stays intact until commit() succeeds!
            assert_eq!(
                fs::read(ow_dir.join("member.txt")).unwrap(),
                b"do_not_truncate"
            );
            unpacker.commit().unwrap();
            assert_eq!(fs::read(&outside).unwrap(), b"do_not_truncate");
            assert_eq!(fs::read(ow_dir.join("member.txt")).unwrap(), b"NEW!");
        }

        // NL apostrophes, bench --pick rejection, threads=max stream default, and auto-codec explicit level
        assert!(parse_natural_tokens(&["benchmark ./data.bin and pick devices".into()]).is_err());
        let apos = parse_natural_tokens(&["compress ./report's.log".into()]).unwrap();
        assert_eq!(apos, vec!["compress", "./report's.log"]);
        let nb_specs = crate::collect_node_specs(
            &[
                "worker1:7878:threads=max".into(),
                "worker2:7878:threads=max,s=5".into(),
            ],
            None,
            6,
        )
        .unwrap();
        assert_eq!(nb_specs[0].streams, 6);
        assert_eq!(nb_specs[1].streams, 5);
        let (_, auto_lvl_max) =
            pick_auto_slab_codec(b"plain ascii text line\n", Preset::Max, Some(1));
        assert_eq!(auto_lvl_max, 1);
        let quoted_unix =
            crate::resource::format_shell_path(Path::new("/tmp/My Config/cluster.conf"), false);
        assert_eq!(quoted_unix, "'/tmp/My Config/cluster.conf'");
    }

    // 10) Pass-4 audit regressions
    {
        use crate::codec::{
            XZ_DECODE_MEM_BYTES, codec_decode_working_mem, codec_encode_working_mem,
        };
        use crate::pool::ByteBudget;
        use crate::resource::{
            MAX_CLUSTER_CONFIG_BYTES, resolve_effective_token, validate_token_security,
        };
        use std::io::Write as _;

        // IPv6 bracket validation & trailing colon NodeSpec
        assert_eq!(
            NodeSpec::parse("worker.example.com:7878:").unwrap().target,
            "worker.example.com:7878"
        );
        assert!(NodeSpec::parse("[not-an-ip]:7878").is_err());
        assert_eq!(
            NodeSpec::parse("[fe80::1%eth0]:7878").unwrap().target,
            "[fe80::1%eth0]:7878"
        );

        // Token resolution parity & shipped sample placeholder rejection
        assert_eq!(
            resolve_effective_token(Some("   "), Some("good_secret_token")),
            "good_secret_token"
        );
        assert_eq!(
            resolve_effective_token(Some(" tok with spaces "), Some("fallback_tok")),
            " tok with spaces "
        );
        assert!(validate_token_security("REPLACE_WITH_YOUR_64_CHAR_HEX_TOKEN").is_err());

        // Bounded regular config read rejects oversized configs & non-regular files
        let big_cfg = dir.join("oversized.conf");
        {
            let mut f = fs::File::create(&big_cfg).unwrap();
            let chunk = vec![b'#'; 64 * 1024];
            for _ in 0..=(MAX_CLUSTER_CONFIG_BYTES / chunk.len()) {
                f.write_all(&chunk).unwrap();
            }
        }
        assert!(load_cluster_file(&big_cfg).is_err());
        #[cfg(unix)]
        assert!(load_cluster_file(Path::new("/dev/null")).is_err());

        // LZMA2 CompMem / DecMem estimates & ByteBudget::acquire_additional forward-progress check
        assert_eq!(
            codec_encode_working_mem(CodecId::Lzma2, 6, 16 * 1024 * 1024),
            94 * 1024 * 1024
        );
        assert_eq!(
            codec_encode_working_mem(CodecId::Lzma2Bcj, 9, 16 * 1024 * 1024),
            674 * 1024 * 1024
        );
        assert_eq!(
            codec_decode_working_mem(CodecId::Lzma2, &[]),
            XZ_DECODE_MEM_BYTES
        );

        let budget_small = ByteBudget::new(512 * 1024 * 1024);
        let g1 = budget_small.acquire(16 * 1024 * 1024).unwrap();
        let g2 = budget_small
            .acquire_additional(674 * 1024 * 1024, 16 * 1024 * 1024)
            .unwrap();
        let bs_clone = budget_small.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let waiter = thread::spawn(move || {
            let acquired = bs_clone.acquire(16 * 1024 * 1024);
            let _ = tx.send(acquired.is_some());
        });
        assert!(
            budget_small.wait_until_waiting(1, std::time::Duration::from_secs(2)),
            "second slab must wait while over-limit reservation is active"
        );
        assert!(matches!(
            rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        drop((g1, g2));
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(2))
                .expect("second slab waiter did not wake on budget release"),
            "second slab must acquire Some after over-limit reservation releases"
        );
        waiter.join().unwrap();

        // NL: invalid CPU, purpose bandwidth test, quoted trailing comma, explicit 'into' over 'to zstd', and '2.5G ram' with CWD 'logs'
        let parse1 = |s: &str| parse_natural_tokens(&[s.to_string()]).unwrap();
        assert!(parse_natural_tokens(&["compress ./logs using 0% cpu".into()]).is_err());
        let purpose = parse1("compress ./report.bin for a bandwidth test");
        assert_eq!(purpose[0], "compress");
        assert_eq!(purpose[1], "./report.bin");
        let qcomma = parse1("decompress file.sqz into \"report,\"");
        assert_eq!(qcomma, vec!["decompress", "file.sqz", "-o", "report,"]);
        let prec = parse1("compress ./report.bin to zstd into ./report.zst");
        assert_eq!(
            prec,
            vec![
                "compress",
                "./report.bin",
                "-o",
                "./report.zst",
                "--codec",
                "zstd"
            ]
        );

        let ram_cwd = dir.join("nl_ram_cwd");
        fs::create_dir_all(ram_cwd.join("logs")).unwrap();
        let ram_args = crate::nl::parse_natural_tokens_in_dir(
            &["compress logs using 2.5G ram".into()],
            &ram_cwd,
        )
        .unwrap();
        assert_eq!(ram_args, vec!["pack", "logs", "--mem-limit", "2.5G"]);
    }

    // 11) Pass-5 audit regressions
    {
        use crate::codec::wire_expand_lz4;
        use crate::container::{
            CHUNK_FLAG_COMPRESSED, ChunkIndexEntry, PackedFileEntry, SQZ_FOOTER_MAGIC,
            SQZ_HEADER_LEN, SQZ_HEADER_MAGIC, ZSTD_SEEKABLE_FOOTER_MAGIC, ZSTD_SKIPPABLE_MAGIC,
        };
        use crate::protocol::StreamCipher;
        use crate::resource::validate_token_security;
        use std::io::Write as _;

        // Reject .zst seek table that leaves preceding data frames unindexed
        let zst_partial = dir.join("partial_index.zst");
        {
            let f1 = compress_block(CodecId::Zstd, 3, b"frame-one-data").unwrap();
            let f2 = compress_block(CodecId::Zstd, 3, b"frame-two-unindexed").unwrap();
            let mut zf = fs::File::create(&zst_partial).unwrap();
            zf.write_all(&f1).unwrap();
            zf.write_all(&f2).unwrap();
            // Seek table indexing only frame 1 (leaves f2 unindexed before footer)
            zf.write_all(&ZSTD_SKIPPABLE_MAGIC.to_le_bytes()).unwrap();
            zf.write_all(&17u32.to_le_bytes()).unwrap();
            zf.write_all(&(f1.len() as u32).to_le_bytes()).unwrap();
            zf.write_all(&14u32.to_le_bytes()).unwrap();
            zf.write_all(&1u32.to_le_bytes()).unwrap();
            zf.write_all(&[0u8]).unwrap();
            zf.write_all(&ZSTD_SEEKABLE_FOOTER_MAGIC.to_le_bytes())
                .unwrap();
        }
        assert!(read_manifest(&mut fs::File::open(&zst_partial).unwrap()).is_err());

        // Reject slab whose orig_offset + orig_len exceeds declared total_orig_size (plus 5-byte control that parses)
        let write_orig_test_sqz = |path: &Path, declared_total: u64| {
            let slab = b"hello";
            let mut f = fs::File::create(path).unwrap();
            let mut hdr = [0u8; SQZ_HEADER_LEN];
            hdr[0..4].copy_from_slice(&SQZ_HEADER_MAGIC);
            hdr[4] = 3;
            hdr[5] = CodecId::Raw as u8;
            hdr[12..20].copy_from_slice(&declared_total.to_le_bytes());
            hdr[20..28].copy_from_slice(&1u64.to_le_bytes());
            f.write_all(&hdr).unwrap();
            f.write_all(slab).unwrap();
            let table_off = SQZ_HEADER_LEN as u64 + slab.len() as u64;
            let mut tbl = [0u8; 36];
            tbl[0..8].copy_from_slice(&(SQZ_HEADER_LEN as u64).to_le_bytes());
            tbl[8..12].copy_from_slice(&(slab.len() as u32).to_le_bytes());
            tbl[12..20].copy_from_slice(&0u64.to_le_bytes());
            tbl[20..24].copy_from_slice(&(slab.len() as u32).to_le_bytes());
            f.write_all(&tbl).unwrap();
            f.write_all(&table_off.to_le_bytes()).unwrap();
            f.write_all(&1u64.to_le_bytes()).unwrap();
            f.write_all(&SQZ_FOOTER_MAGIC).unwrap();
        };
        let ok_orig_sqz = dir.join("ok_orig_5.sqz");
        write_orig_test_sqz(&ok_orig_sqz, 5);
        let ok_manifest = read_manifest(&mut fs::File::open(&ok_orig_sqz).unwrap()).unwrap();
        assert_eq!(ok_manifest.total_orig_size, 5);
        assert_eq!(ok_manifest.entries.len(), 1);

        let oob_orig_sqz = dir.join("oob_orig.sqz");
        write_orig_test_sqz(&oob_orig_sqz, 4); // orig_len = 5 > declared output size 4
        let oob_err = format!(
            "{:#}",
            read_manifest(&mut fs::File::open(&oob_orig_sqz).unwrap()).unwrap_err()
        );
        assert!(
            oob_err.contains("exceeds declared output size"),
            "expected orig-range bounds error, got: {}",
            oob_err
        );

        // finalize_sqz enforces seek-table RAM cap before writing metadata (exercised without multi-million alloc)
        {
            use crate::container::finalize_sqz_with_cap;
            let cap_path = dir.join("writer_cap.sqz");
            let mut cap_f = fs::File::create(&cap_path).unwrap();
            let dummy = ChunkIndexEntry {
                chunk_id: 0,
                comp_offset: 80,
                comp_len: 1,
                orig_offset: 0,
                orig_len: 1,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Raw,
            };
            let many = vec![dummy; 30_000];
            let err = format!(
                "{:#}",
                finalize_sqz_with_cap(
                    &mut cap_f,
                    CodecId::Raw,
                    1,
                    64 * 1024,
                    1,
                    [0u8; 32],
                    &many,
                    &[],
                    2 * 1024 * 1024,
                )
                .unwrap_err()
            );
            assert!(
                err.contains("MiB cap"),
                "expected seek-table cap error, got: {}",
                err
            );
        }

        // Excess decoder output rejected & wire LZ4 requires exact length even for orig_len == 0
        let xz_64 = compress_block(CodecId::Lzma2, 1, &[b'X'; 64]).unwrap();
        assert!(decompress_block(CodecId::Lzma2, &xz_64, 16).is_err());
        let mut fake_lz4_zero = (16u32).to_le_bytes().to_vec();
        fake_lz4_zero.extend_from_slice(&[0u8; 16]);
        assert!(wire_expand_lz4(&fake_lz4_zero, 0).is_err());

        // Whitespace-only token, multiline NodeSpec, AEAD zeroed clear xxh3, fixed-level clamp, local-only schedule, file-as-dir conflict
        assert!(validate_token_security("        ").is_err());
        assert!(NodeSpec::parse("worker:7878:threads=8\nmem=2G").is_err());
        let cfg_spec = NodeSpec::parse("worker:7878:threads=max,mem=2G")
            .unwrap()
            .to_config_line();
        assert_eq!(NodeSpec::parse(&cfg_spec).unwrap().target, "worker:7878");

        let mut tx_aead = StreamCipher::new([0x42u8; 32], SecurityMode::Aead, 1, true);
        let mut rx_aead = StreamCipher::new([0x42u8; 32], SecurityMode::Aead, 1, false);
        let mut wire_buf = Vec::new();
        let mut caps_payload = WorkerCaps {
            hostname: "h".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "cpu".into(),
            total_threads: 4,
            max_threads: 4,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        }
        .encode();
        tx_aead
            .write_frame(
                &mut wire_buf,
                FrameHeader {
                    msg_type: MsgType::AuthOk,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: caps_payload.len() as u32,
                    payload_len: caps_payload.len() as u32,
                    xxh3: 0xDEAD_BEEF,
                },
                &mut caps_payload,
            )
            .unwrap();
        let clear_hdr = FrameHeader::decode(wire_buf[..32].try_into().unwrap()).unwrap();
        assert_eq!(
            clear_hdr.xxh3, 0,
            "AEAD header must keep cleartext xxh3 zeroed"
        );
        let mut dec_buf = Vec::new();
        assert_eq!(
            rx_aead
                .read_frame_into(&mut &wire_buf[..], &mut dec_buf, 64 * 1024)
                .unwrap()
                .msg_type,
            MsgType::AuthOk
        );

        let (_, _, eff_fast, exp_fast, is_auto_fast) =
            crate::resolve_preset_codec("fast", None, Some(99)).unwrap();
        assert!(!is_auto_fast);
        assert_eq!(eff_fast, 22);
        assert_eq!(exp_fast, Some(22));
        let (_, _, _, exp_small, is_auto_small) =
            crate::resolve_preset_codec("small", None, Some(99)).unwrap();
        assert!(is_auto_small);
        assert_eq!(exp_small, Some(99));

        let remote_cfg_path = dir.join("quoted_remote.conf");
        fs::write(&remote_cfg_path, "node = 10.0.0.5:7878\n").unwrap();
        let ca_loc = crate::ClusterCommonArgs {
            cluster: Some(remote_cfg_path),
            local: false,
            node: Vec::new(),
            nodes: None,
            token: String::new(),
            security: None,
            wire_codec: None,
            mem_limit: None,
            streams: None,
            local_threads: None,
        };
        let loc_rc =
            crate::resolve_cluster_for_schedule(&ca_loc, 2, ScheduleMode::LocalOnly).unwrap();
        assert!(crate::require_token_if_remote(&loc_rc).is_ok());
        assert!(loc_rc.specs.iter().all(|s| s.is_local));

        let conflict_dir = dir.join("file_dir_conflict");
        fs::create_dir_all(&conflict_dir).unwrap();
        fs::write(conflict_dir.join("report"), b"existing").unwrap();
        let bad_tree = vec![
            PackedFileEntry {
                rel_path: "report".into(),
                stream_offset: 0,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "report/part.txt".into(),
                stream_offset: 4,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        assert!(
            crate::archiver::MultiFileUnpacker::prepare(&conflict_dir, &bad_tree, 8, true).is_err()
        );
        assert_eq!(fs::read(conflict_dir.join("report")).unwrap(), b"existing");

        // NL: local net-bench, invalid 0G RAM, and purpose 'to save space' vs extract destination
        let parse1 = |s: &str| parse_natural_tokens(&[s.to_string()]).unwrap();
        assert!(parse_natural_tokens(&["test network locally".into()]).is_err());
        assert!(parse_natural_tokens(&["compress ./file.bin using 0G RAM".into()]).is_err());
        let purpose_save = parse1("pack ./logs to save space");
        assert_eq!(purpose_save, vec!["pack", "./logs"]);
        let dry_worker = <crate::Cli as clap::Parser>::try_parse_from([
            "crushgrid",
            "do",
            "--dry-run",
            "start worker",
        ])
        .unwrap();
        assert!(crate::dispatch(dry_worker).is_ok());
    }
}

#[test]
fn test_pass6_audit_regressions() {
    use crate::container::{
        CHUNK_FLAG_COMPRESSED, ChunkIndexEntry, PackedFileEntry, finalize_sqz,
        write_sqz_header_placeholder,
    };
    let dir = temp_test_dir("pass6_audit");

    // [1] Oversized seek-table budget rejected before opening destination output
    assert!(
        crate::container::validate_compress_chunk_budget(ContainerFormat::Sqz, 4_194_304).is_err()
    );
    assert!(
        crate::container::validate_compress_chunk_budget(ContainerFormat::ZstdSeekable, 5_000_000)
            .is_err()
    );

    // [3] Reject overlapping spans (covering full declared output) and disjoint gapped spans separately,
    //     while allowing shared compressed ranges (tested as positive control below)
    let bad_overlap_sqz = dir.join("overlap.sqz");
    {
        use std::io::Write;
        let comp_a = compress_block(CodecId::Zstd, 3, b"abcdef").unwrap();
        let comp_b = compress_block(CodecId::Zstd, 3, b"efgh").unwrap();
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&bad_overlap_sqz)
            .unwrap();
        write_sqz_header_placeholder(&mut f).unwrap();
        f.write_all(&comp_a).unwrap();
        let comp_b_off = 80 + comp_a.len() as u64;
        f.write_all(&comp_b).unwrap();
        let entries = vec![
            ChunkIndexEntry {
                chunk_id: 0,
                comp_offset: 80,
                comp_len: comp_a.len() as u32,
                orig_offset: 0,
                orig_len: 6,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Zstd,
            },
            ChunkIndexEntry {
                chunk_id: 1,
                comp_offset: comp_b_off,
                comp_len: comp_b.len() as u32,
                orig_offset: 4,
                orig_len: 4,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Zstd,
            },
        ];
        finalize_sqz(&mut f, CodecId::Zstd, 3, 6, 8, [0u8; 32], &entries, &[]).unwrap();
    }
    assert!(
        read_manifest(&mut fs::File::open(&bad_overlap_sqz).unwrap()).is_err(),
        "overlapping slabs covering full declared output must be rejected"
    );

    let bad_gap_sqz = dir.join("gap.sqz");
    {
        use std::io::Write;
        let comp_a = compress_block(CodecId::Zstd, 3, b"ab").unwrap();
        let comp_b = compress_block(CodecId::Zstd, 3, b"efgh").unwrap();
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&bad_gap_sqz)
            .unwrap();
        write_sqz_header_placeholder(&mut f).unwrap();
        f.write_all(&comp_a).unwrap();
        let comp_b_off = 80 + comp_a.len() as u64;
        f.write_all(&comp_b).unwrap();
        let entries = vec![
            ChunkIndexEntry {
                chunk_id: 0,
                comp_offset: 80,
                comp_len: comp_a.len() as u32,
                orig_offset: 0,
                orig_len: 2,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Zstd,
            },
            ChunkIndexEntry {
                chunk_id: 1,
                comp_offset: comp_b_off,
                comp_len: comp_b.len() as u32,
                orig_offset: 4,
                orig_len: 4,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Zstd,
            },
        ];
        finalize_sqz(&mut f, CodecId::Zstd, 3, 4, 8, [0u8; 32], &entries, &[]).unwrap();
    }
    assert!(
        read_manifest(&mut fs::File::open(&bad_gap_sqz).unwrap()).is_err(),
        "disjoint slabs leaving a gap must be rejected"
    );

    // [4] Reverse-order file/dir conflict + deep nesting trie preflight
    let trie_dir = dir.join("trie_preflight");
    fs::create_dir_all(&trie_dir).unwrap();
    let rev_conflict = vec![
        PackedFileEntry {
            rel_path: "a/b/c.txt".into(),
            stream_offset: 0,
            size: 4,
            mtime_secs: 0,
            is_dir: false,
        },
        PackedFileEntry {
            rel_path: "a/b".into(),
            stream_offset: 4,
            size: 4,
            mtime_secs: 0,
            is_dir: false,
        },
    ];
    assert!(
        crate::archiver::MultiFileUnpacker::prepare(&trie_dir, &rev_conflict, 8, true).is_err()
    );
    let mut deep_rel = (0..120)
        .map(|i| format!("d{}", i))
        .collect::<Vec<_>>()
        .join("/");
    deep_rel.push_str("/leaf.bin");
    let deep_ok = vec![PackedFileEntry {
        rel_path: deep_rel,
        stream_offset: 0,
        size: 4,
        mtime_secs: 0,
        is_dir: false,
    }];
    assert!(crate::archiver::MultiFileUnpacker::prepare(&trie_dir, &deep_ok, 4, true).is_ok());

    // [7] Symlink extract root refused before handle use (Unix)
    #[cfg(unix)]
    {
        let real_root = dir.join("real_extract_root");
        let sym_root = dir.join("sym_extract_root");
        fs::create_dir_all(&real_root).unwrap();
        std::os::unix::fs::symlink(&real_root, &sym_root).unwrap();
        let simple_entry = vec![PackedFileEntry {
            rel_path: "hello.txt".into(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        assert!(
            crate::archiver::MultiFileUnpacker::prepare(&sym_root, &simple_entry, 5, true).is_err()
        );
    }

    // [8] Short LZ4 payload vs declared/expected length rejected by wire_expand_lz4
    let short_comp = lz4_flex::block::compress(b"abcd");
    let mut forged = Vec::with_capacity(4 + short_comp.len());
    forged.extend_from_slice(&16u32.to_le_bytes());
    forged.extend_from_slice(&short_comp);
    assert!(crate::codec::wire_expand_lz4(&forged, 16).is_err());

    // [9][12][15][17] NL precedence & quoting fixes
    let excl_out = parse_natural_tokens(&["pack ./data excluding output locally".into()]).unwrap();
    assert!(!excl_out.contains(&"-o".to_string()));
    assert!(excl_out.windows(2).any(|w| w == ["--exclude", "output"]));
    assert!(excl_out.contains(&"--local".to_string()));

    let ext_list = parse_natural_tokens(&["extract backup.sqz and list files".into()]).unwrap();
    assert_eq!(ext_list, vec!["unpack", "backup.sqz"]);
    let insp_list = parse_natural_tokens(&["inspect backup.sqz and list files".into()]).unwrap();
    assert_eq!(insp_list, vec!["inspect", "backup.sqz", "--list"]);

    assert!(parse_natural_tokens(&["decompress report.sqz into".into()]).is_err());
    assert_eq!(
        crate::nl::format_resolved_command_powershell(&["pack".into(), "O'Neil.bin".into()]),
        "pack 'O''Neil.bin'"
    );

    // [10] Non-UTF-8 filename byte preservation on default output paths (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let weird_src = std::path::Path::new(std::ffi::OsStr::from_bytes(b"bad_\xff_src.bin"));
        assert_eq!(
            crate::default_pack_output(weird_src).as_os_str().as_bytes(),
            b"bad_\xff_src.bin.sqz"
        );
        let weird_arc = std::path::Path::new(std::ffi::OsStr::from_bytes(b"bad_\xff_src.bin.zst"));
        assert_eq!(
            crate::default_extract_output(weird_arc, false)
                .unwrap()
                .as_os_str()
                .as_bytes(),
            b"bad_\xff_src.bin"
        );
    }

    // [11][14][19] parse_size > 0 byte rounding, `local-*` DNS worker target, guide token placeholder
    assert!(crate::resource::parse_size("0.5").is_err());
    let dns_local_prefix = NodeSpec::parse("local-worker.example.com:7878").unwrap();
    assert!(!dns_local_prefix.is_local);
    assert_eq!(dns_local_prefix.target, "local-worker.example.com:7878");
    assert!(crate::resource::validate_token_security("<64-hex-char-token>").is_err());

    // [16] Dry-run validates resolved CLI flags without executing:
    //      - Leading-hyphen destination now resolves to `--output=-restored` and passes Clap validation.
    //      - Invalid NL/CLI requests still fail during `--dry-run` without executing.
    let dash_dry = <crate::Cli as clap::Parser>::try_parse_from([
        "crushgrid",
        "do",
        "--dry-run",
        "decompress report.sqz into -restored",
    ])
    .unwrap();
    assert!(crate::dispatch(dash_dry).is_ok());
    assert!(
        <crate::Cli as clap::Parser>::try_parse_from([
            "crushgrid",
            "decompress",
            "report.sqz",
            "-o",
            "-restored",
        ])
        .is_err()
    );
    let bad_dry = <crate::Cli as clap::Parser>::try_parse_from([
        "crushgrid",
        "do",
        "--dry-run",
        "bench report.bin into out.sqz",
    ])
    .unwrap();
    assert!(crate::dispatch(bad_dry).is_err());

    // [20] Benchmark never clobbers an input colliding with its `.crushgrid_bench_<pid>` scratch candidate,
    // and passes explicitly non-UTF-8 native OsStr paths on Unix filesystems that allow them (APFS rejects EILSEQ).
    #[cfg(unix)]
    let bench_dir = {
        use std::os::unix::ffi::OsStringExt;
        let nonutf8 = dir.join(std::ffi::OsString::from_vec(b"bench_nonutf8_\xff".to_vec()));
        if fs::create_dir_all(&nonutf8).is_ok() {
            nonutf8
        } else {
            let fallback = dir.join("bench_safe");
            fs::create_dir_all(&fallback).unwrap();
            fallback
        }
    };
    #[cfg(not(unix))]
    let bench_dir = {
        let p = dir.join("bench_safe");
        fs::create_dir_all(&p).unwrap();
        p
    };
    let bench_inp = bench_dir.join(format!(".crushgrid_bench_{}", std::process::id()));
    let bench_bytes = vec![0x5Au8; 64 * 1024];
    fs::write(&bench_inp, &bench_bytes).unwrap();
    let bench_cli = <crate::Cli as clap::Parser>::try_parse_from([
        std::ffi::OsStr::new("crushgrid"),
        std::ffi::OsStr::new("bench"),
        bench_inp.as_os_str(),
        std::ffi::OsStr::new("--local"),
        std::ffi::OsStr::new("--preset"),
        std::ffi::OsStr::new("fast"),
    ])
    .unwrap();
    crate::dispatch(bench_cli).unwrap();
    assert_eq!(fs::read(&bench_inp).unwrap(), bench_bytes);

    // [22] Response shrink reservation bound non-zero when enabled
    assert!(crate::codec::wire_shrink_max_bytes(true, false, 65_536) >= 65_536);
    assert!(crate::codec::wire_shrink_max_bytes(false, true, 65_536) >= 65_536);
    assert_eq!(crate::codec::wire_shrink_max_bytes(false, false, 65_536), 0);
}

#[test]
fn test_pass7_audit_regressions() {
    use crate::container::{ChunkIndexEntry, MAX_ZST_SEEKABLE_DECODE_BYTES, PackedFileEntry};
    use std::io::Write as _;

    let dir = temp_test_dir("pass7_audit");

    // [2] Seekable .zst admits valid 128 MiB frames through read_manifest AND run_decompress, while .sqz retains 64 MiB cap
    let (zst_max_orig, _) = crate::container::slab_size_caps(ContainerFormat::ZstdSeekable);
    assert!(zst_max_orig >= 128 * 1024 * 1024);
    assert_eq!(MAX_ZST_SEEKABLE_DECODE_BYTES, 128 * 1024 * 1024);
    let (sqz_max_orig, _) = crate::container::slab_size_caps(ContainerFormat::Sqz);
    assert_eq!(sqz_max_orig, crate::codec::MAX_DECODE_MEM_BYTES);
    {
        use std::io::Read as _;
        const TOTAL_128M: usize = 128 * 1024 * 1024;
        const CHUNK_64K: usize = 64 * 1024;
        let fill_chunk = |block_idx: u32, dst: &mut [u8]| {
            // Deterministic nonzero repeating block tagged with its 4-byte block index (fast to encode, catches corruption/zero-fill/swaps)
            let tag = block_idx.to_le_bytes();
            for (i, b) in dst.iter_mut().enumerate() {
                *b = if i < 4 {
                    tag[i] ^ 0xA5
                } else {
                    (((i * 31 + 17) & 0x7F) as u8).max(1)
                };
            }
        };
        let mut src_128m = vec![0u8; TOTAL_128M];
        for (idx, blk) in src_128m
            .as_chunks_mut::<CHUNK_64K>()
            .0
            .iter_mut()
            .enumerate()
        {
            fill_chunk(idx as u32, blk);
        }
        let zst_frame = compress_block(CodecId::Zstd, 1, &src_128m).unwrap();
        drop(src_128m);
        let zst_128m = dir.join("frame_128m.zst");
        let out_128m = dir.join("frame_128m.out");
        {
            let mut f = fs::File::create(&zst_128m).unwrap();
            f.write_all(&zst_frame).unwrap();
            let entry = ChunkIndexEntry {
                chunk_id: 0,
                comp_offset: 0,
                comp_len: zst_frame.len() as u32,
                orig_offset: 0,
                orig_len: TOTAL_128M as u32,
                xxh3_64: 0,
                chunk_flags: crate::container::CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Zstd,
            };
            crate::container::write_zstd_seekable_footer(&mut f, &[entry]).unwrap();
        }
        let manifest_128 = read_manifest(&mut fs::File::open(&zst_128m).unwrap()).unwrap();
        assert_eq!(manifest_128.entries.len(), 1);
        assert_eq!(manifest_128.entries[0].orig_len, TOTAL_128M as u32);
        let local_nodes = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        run_decompress(DecompressParams {
            input_path: &zst_128m,
            output_path: &out_128m,
            allow_overwrite: true,
            mem_limit_bytes: 512 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            verify: false,
            token: "",
            nodes: &local_nodes,
            quiet: true,
        })
        .unwrap();
        assert_eq!(fs::metadata(&out_128m).unwrap().len(), TOTAL_128M as u64);
        let mut out_f = fs::File::open(&out_128m).unwrap();
        let mut got_chunk = vec![0u8; CHUNK_64K];
        let mut exp_chunk = vec![0u8; CHUNK_64K];
        for idx in 0..(TOTAL_128M / CHUNK_64K) {
            out_f.read_exact(&mut got_chunk).unwrap();
            fill_chunk(idx as u32, &mut exp_chunk);
            assert_eq!(
                got_chunk, exp_chunk,
                "decoded 128 MiB chunk {} mismatch",
                idx
            );
        }
        let _ = fs::remove_file(&out_128m);
    }

    // [3] Overwrite preserves restrictive 0600 file permissions on Unix (never widens to 0644) and stages until commit()
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ow_dir = dir.join("ow_perm");
        fs::create_dir_all(&ow_dir).unwrap();
        let secret_file = ow_dir.join("secret.key");
        fs::write(&secret_file, b"old_top_secret").unwrap();
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();
        let entry = vec![PackedFileEntry {
            rel_path: "secret.key".into(),
            stream_offset: 0,
            size: 14,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut unpacker =
            crate::archiver::MultiFileUnpacker::prepare(&ow_dir, &entry, 14, true).unwrap();
        unpacker.write_slab(0, b"new_top_secret").unwrap();
        assert_eq!(fs::read(&secret_file).unwrap(), b"old_top_secret");
        unpacker.commit().unwrap();
        let mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "overwrite MUST preserve 0600 permissions instead of widening"
        );
        assert_eq!(fs::read(&secret_file).unwrap(), b"new_top_secret");
    }

    // [7] Zstd working memory estimate accounts for level/LDM AND actually releases oversized TLS CCtx after encoding
    let z_l1_small = crate::codec::codec_encode_working_mem(CodecId::Zstd, 1, 64 * 1024);
    let z_l22_big = crate::codec::codec_encode_working_mem(CodecId::Zstd, 22, 8 * 1024 * 1024);
    assert!(z_l1_small > 0, "Zstd L1 working memory must be non-zero");
    assert!(
        z_l22_big > z_l1_small,
        "Zstd L22 8 MiB working memory ({}) must exceed L1 64 KiB ({})",
        z_l22_big,
        z_l1_small
    );
    {
        // Encode a 1.5 MiB L19 slab (allocating >4 MiB LDM/WindowLog(25) CCtx workspace) and verify TLS CCtx shrinks back <= 4 MiB
        let big_slab = vec![b'Z'; 1_536 * 1024];
        assert!(
            crate::codec::codec_encode_working_mem(CodecId::Zstd, 19, big_slab.len())
                > 4 * 1024 * 1024
        );
        let _ = compress_block(CodecId::Zstd, 19, &big_slab).unwrap();
        let retained = crate::codec::tls_zstd_cctx_sizeof();
        assert!(
            retained <= 4 * 1024 * 1024,
            "oversized Zstd TLS CCtx ({} bytes) must be released after encoding",
            retained
        );
    }

    // [9] Implicit unpack refuses existing dest_root exclusively, and overwrite-mode prepare failure rolls back newly created files/dirs AND leaves existing files untouched
    {
        let rb_dir = dir.join("rollback_collide");
        fs::create_dir_all(&rb_dir).unwrap();
        fs::write(rb_dir.join("b.txt"), b"keep_existing_b").unwrap();
        fs::create_dir_all(rb_dir.join("blocking_dir")).unwrap();
        let implicit_ents = vec![
            PackedFileEntry {
                rel_path: "sub/a.txt".into(),
                stream_offset: 0,
                size: 5,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "b.txt".into(),
                stream_offset: 5,
                size: 5,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        let imp_err = format!(
            "{:#}",
            crate::archiver::MultiFileUnpacker::prepare(&rb_dir, &implicit_ents, 10, false)
                .err()
                .expect("implicit unpack must fail atomically on existing dest_root")
        );
        assert!(
            imp_err.contains("refusing to extract into existing"),
            "unexpected err: {}",
            imp_err
        );
        assert!(!rb_dir.join("sub/a.txt").exists());

        // Mid-prepare failure with allow_overwrite=true (entry 1 creates new sub/a.txt, entry 2 stages overwrite of b.txt,
        // entry 3 collides with existing directory `blocking_dir`) rolls back everything and leaves b.txt intact!
        let ow_fail_ents = vec![
            PackedFileEntry {
                rel_path: "sub/a.txt".into(),
                stream_offset: 0,
                size: 5,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "b.txt".into(),
                stream_offset: 5,
                size: 5,
                mtime_secs: 0,
                is_dir: false,
            },
            PackedFileEntry {
                rel_path: "blocking_dir".into(),
                stream_offset: 10,
                size: 5,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        assert!(
            crate::archiver::MultiFileUnpacker::prepare(&rb_dir, &ow_fail_ents, 15, true).is_err()
        );
        assert!(
            !rb_dir.join("sub/a.txt").exists(),
            "newly created a.txt MUST be rolled back on prepare failure"
        );
        assert!(
            !rb_dir.join("sub").exists(),
            "newly created empty dir MUST be rolled back on failure"
        );
        assert_eq!(
            fs::read(rb_dir.join("b.txt")).unwrap(),
            b"keep_existing_b",
            "existing overwrite target MUST stay intact when prepare fails"
        );
        // Ensure zero staged temp files remain in rb_dir
        let leftovers: Vec<_> = fs::read_dir(&rb_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".cg_unpack_tmp_")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged temp files must be cleaned on prepare failure"
        );
    }

    // [10] Worker hard memory budget rejects jobs larger than worker's max_bytes
    assert!(
        crate::worker::check_worker_hard_mem_budget(128 * 1024 * 1024, 64 * 1024 * 1024).is_err()
    );
    assert!(
        crate::worker::check_worker_hard_mem_budget(32 * 1024 * 1024, 64 * 1024 * 1024).is_ok()
    );

    // [11] Checked integer parse_size allows usize::MAX and rejects usize::MAX + 1 cleanly
    let max_b = format!("{}B", usize::MAX);
    assert_eq!(crate::resource::parse_size(&max_b).unwrap(), usize::MAX);
    let over_max_b = format!("{}B", (usize::MAX as u128) + 1);
    assert!(crate::resource::parse_size(&over_max_b).is_err());

    // [13] init with explicit Some(&[]) stays non-interactive (no stdin prompt) and writes local-only config
    {
        let init_conf = dir.join("nonint_cluster.conf");
        crate::resource::run_init_wizard(Some(&init_conf), Some(&[]), "aead", false).unwrap();
        let loaded = load_cluster_file(&init_conf).unwrap();
        assert_eq!(loaded.nodes.len(), 1);
        assert!(loaded.nodes[0].starts_with("local:"));
    }

    // [14][16][17] NL extraction trailing `local`, operand vs `output` cue & `output to`, + typographic apostrophe PowerShell
    let ext_local =
        crate::nl::parse_natural_tokens_in_dir(&["extract backup.sqz to local".into()], &dir)
            .unwrap();
    assert_eq!(ext_local, vec!["unpack", "backup.sqz", "-o", "local"]);
    let comp_purpose =
        crate::nl::parse_natural_tokens_in_dir(&["compress report.bin to save space".into()], &dir)
            .unwrap();
    assert_eq!(comp_purpose, vec!["compress", "report.bin"]);

    let cue_dir = dir.join("nl_output_file");
    fs::create_dir_all(&cue_dir).unwrap();
    fs::write(cue_dir.join("output"), b"payload").unwrap();
    let comp_out_file =
        crate::nl::parse_natural_tokens_in_dir(&["compress output locally".into()], &cue_dir)
            .unwrap();
    assert!(!comp_out_file.contains(&"-o".to_string()));
    assert!(comp_out_file.contains(&"output".to_string()));
    assert!(comp_out_file.contains(&"--local".to_string()));

    let out_to =
        parse_natural_tokens(&["compress ./report.bin and output to ./backup.sqz".into()]).unwrap();
    assert_eq!(
        out_to,
        vec!["compress", "./report.bin", "-o", "./backup.sqz"]
    );

    assert_eq!(
        crate::nl::format_resolved_command_powershell(&[
            "compress".into(),
            "O\u{2019}Neil.bin".into()
        ]),
        "compress 'O\u{2019}\u{2019}Neil.bin'"
    );
    assert_eq!(
        crate::resource::format_shell_path(std::path::Path::new("O\u{2019}Neil.bin"), true),
        "'O\u{2019}\u{2019}Neil.bin'"
    );

    // [15] IPv6 numeric zone resolves cleanly and nonexistent interface name errors clearly
    let addrs = crate::resource::resolve_target_addrs("[fe80::1%7]:7878").unwrap();
    assert_eq!(addrs.len(), 1);
    assert!(crate::resource::resolve_target_addrs("[fe80::1%nonexistent_iface_999]:7878").is_err());
}

#[test]
fn test_pass8_audit_regressions() {
    use crate::codec::{codec_compress_output_bound, codec_encode_working_mem};
    use crate::container::{
        CHUNK_FLAG_DEDUP_REF, SQZ_FOOTER_MAGIC, SQZ_HEADER_LEN, SQZ_HEADER_MAGIC,
    };
    use crate::resource::{MAX_CLUSTER_CONFIG_BYTES, format_init_guidance, run_init_wizard};
    use crate::worker::compute_worker_job_budget_bytes;
    use std::io::Write as _;

    let dir = temp_test_dir("pass8_audit");

    // [#7] Bzip3 negative level clamps to level 1 (not u32 wrap to 16 MiB) matching compress_block
    let bz3_neg = codec_encode_working_mem(CodecId::Bzip3, -1, 16 * 1024 * 1024);
    let bz3_one = codec_encode_working_mem(CodecId::Bzip3, 1, 16 * 1024 * 1024);
    let bz3_16 = codec_encode_working_mem(CodecId::Bzip3, 16, 16 * 1024 * 1024);
    assert_eq!(bz3_neg, bz3_one);
    assert!(bz3_neg < bz3_16);

    // [#5] Worker compression budget charges codec_compress_output_bound (exceeding raw input len for Zstd)
    let raw_1m = 1024 * 1024usize;
    let zstd_bound = codec_compress_output_bound(CodecId::Zstd, raw_1m);
    assert!(zstd_bound > raw_1m);
    let work_z = codec_encode_working_mem(CodecId::Zstd, 3, raw_1m);
    let b_plain = compute_worker_job_budget_bytes(
        Some(CodecId::Zstd),
        false,
        false,
        false,
        false,
        false,
        raw_1m,
        raw_1m,
        work_z,
        crate::container::MAX_STORED_SLAB_BYTES,
    );
    assert_eq!(b_plain, raw_1m + zstd_bound + work_z);
    let b_wire = compute_worker_job_budget_bytes(
        Some(CodecId::Zstd),
        false,
        false,
        true,
        false,
        false,
        raw_1m / 2,
        raw_1m,
        work_z,
        crate::container::MAX_STORED_SLAB_BYTES,
    );
    assert_eq!(b_wire, (raw_1m / 2) + raw_1m + zstd_bound + work_z);

    // [#2] Dedup shared compressed range and out-of-order orig_offset both validate cleanly under seek-table budget
    {
        let dedup_sqz = dir.join("dedup_ooo.sqz");
        let slab = b"ABCD";
        let mut f = fs::File::create(&dedup_sqz).unwrap();
        let mut hdr = [0u8; SQZ_HEADER_LEN];
        hdr[0..4].copy_from_slice(&SQZ_HEADER_MAGIC);
        hdr[4] = 3;
        hdr[5] = CodecId::Raw as u8;
        hdr[12..20].copy_from_slice(&8u64.to_le_bytes());
        hdr[20..28].copy_from_slice(&2u64.to_le_bytes());
        f.write_all(&hdr).unwrap();
        f.write_all(slab).unwrap();
        let table_off = SQZ_HEADER_LEN as u64 + slab.len() as u64;
        // Write entry 1 (orig 4..8) before entry 0 (orig 0..4), both sharing comp range SQZ_HEADER_LEN..+4
        for (orig_off, flags) in [(4u64, CHUNK_FLAG_DEDUP_REF), (0u64, 0u8)] {
            let mut tbl = [0u8; 36];
            tbl[0..8].copy_from_slice(&(SQZ_HEADER_LEN as u64).to_le_bytes());
            tbl[8..12].copy_from_slice(&(slab.len() as u32).to_le_bytes());
            tbl[12..20].copy_from_slice(&orig_off.to_le_bytes());
            tbl[20..24].copy_from_slice(&(slab.len() as u32).to_le_bytes());
            tbl[32] = flags;
            tbl[33] = CodecId::Raw as u8;
            f.write_all(&tbl).unwrap();
        }
        f.write_all(&table_off.to_le_bytes()).unwrap();
        f.write_all(&2u64.to_le_bytes()).unwrap();
        f.write_all(&SQZ_FOOTER_MAGIC).unwrap();
        drop(f);
        let m = read_manifest(&mut fs::File::open(&dedup_sqz).unwrap()).unwrap();
        assert_eq!(m.entries.len(), 2);
        assert_eq!(m.total_orig_size, 8);
    }

    // [#4] ByteBudget supports concurrent blocked acquirers without spinning and wakes cleanly on release
    {
        use crate::pool::ByteBudget;
        let b = ByteBudget::new(100);
        let g0 = b.acquire(80).unwrap();
        let (tx1, rx) = std::sync::mpsc::channel();
        let tx2 = tx1.clone();
        let b1 = b.clone();
        let b2 = b.clone();
        let t1 = thread::spawn(move || {
            let ok = b1.acquire(50).is_some();
            let _ = tx1.send(ok);
        });
        let t2 = thread::spawn(move || {
            let ok = b2.acquire(50).is_some();
            let _ = tx2.send(ok);
        });
        assert!(b.wait_until_waiting(2, std::time::Duration::from_secs(2)));
        drop(g0);
        let mut results = Vec::with_capacity(2);
        for _ in 0..2 {
            match rx.recv_timeout(std::time::Duration::from_secs(2)) {
                Ok(v) => results.push(v),
                Err(e) => {
                    b.cancel();
                    let _ = t1.join();
                    let _ = t2.join();
                    panic!("ByteBudget waiter missed wake-up: {}", e);
                }
            }
        }
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(results, vec![true, true]);
    }

    // [#6] Permanent worker memory admission rejection routes XZ decode to eligible worker instead of failing,
    // and fails fast with memory error when no eligible worker can admit it.
    {
        let tok = "Pass8AdmissionTestToken999!";
        let xz_src = dir.join("xz_src.bin");
        let xz_arc = dir.join("xz_src.sqz");
        let xz_out_ok = dir.join("xz_out_ok.bin");
        let xz_out_fail = dir.join("xz_out_fail.bin");
        let payload = vec![b'X'; 128 * 1024];
        fs::write(&xz_src, &payload).unwrap();
        let local_only = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        run_compress(CompressParams {
            input_path: &xz_src,
            output_path: &xz_arc,
            allow_overwrite: true,
            codec: CodecId::Lzma2,
            level: 1,
            explicit_level: Some(1),
            preset: Preset::Balanced,
            auto_codec: false,
            format: ContainerFormat::Sqz,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 256 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &local_only,
            quiet: true,
        })
        .unwrap();

        // Worker A: 64 MiB hard limit (cannot admit 128 MiB XZ decode workspace)
        let (addr_small, stop_small, handle_small) =
            crate::worker::spawn_test_worker(tok.to_string(), 2, 64 * 1024 * 1024);
        // Worker B: 512 MiB hard limit (can admit 128 MiB XZ decode workspace)
        let (addr_big, stop_big, handle_big) =
            crate::worker::spawn_test_worker(tok.to_string(), 2, 512 * 1024 * 1024);

        let small_spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr_small)).unwrap();
        let big_spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr_big)).unwrap();

        // Case A: Cluster has small (64 MiB) + big (512 MiB) remote workers -> succeeds on big worker!
        let probed_pair = probe_nodes(&[small_spec.clone(), big_spec], tok, SecurityMode::Aead);
        assert!(probed_pair.iter().all(|p| p.reachable));
        run_decompress(DecompressParams {
            input_path: &xz_arc,
            output_path: &xz_out_ok,
            allow_overwrite: true,
            mem_limit_bytes: 512 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            verify: true,
            token: tok,
            nodes: &probed_pair,
            quiet: true,
        })
        .unwrap();
        assert_eq!(fs::read(&xz_out_ok).unwrap(), payload);

        // Case B: Cluster has ONLY small (64 MiB) remote worker -> fails fast with hard memory error
        let probed_small = probe_nodes(&[small_spec], tok, SecurityMode::Aead);
        let adm_err = format!(
            "{:#}",
            run_decompress(DecompressParams {
                input_path: &xz_arc,
                output_path: &xz_out_fail,
                allow_overwrite: true,
                mem_limit_bytes: 512 * 1024 * 1024,
                security: SecurityMode::Aead,
                schedule: ScheduleMode::ForceAll,
                wire_codec: crate::protocol::WireCodec::Auto,
                hedge: false,
                verify: false,
                token: tok,
                nodes: &probed_small,
                quiet: true,
            })
            .unwrap_err()
        );
        assert!(
            adm_err.contains("exceeds worker hard memory limit"),
            "expected worker hard memory admission error, got: {}",
            adm_err
        );

        stop_small.store(true, std::sync::atomic::Ordering::Release);
        stop_big.store(true, std::sync::atomic::Ordering::Release);
        let _ = handle_small.join();
        let _ = handle_big.join();
    }

    // [#9] Dropping uncommitted MultiFileUnpacker removes staged overwrite temps and keeps original target intact
    {
        let stage_dir = dir.join("staged_abort");
        fs::create_dir_all(&stage_dir).unwrap();
        let target = stage_dir.join("important.dat");
        fs::write(&target, b"ORIGINAL_DATA").unwrap();
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "important.dat".into(),
            stream_offset: 0,
            size: 13,
            mtime_secs: 0,
            is_dir: false,
        }];
        {
            let unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&stage_dir, &ents, 13, true).unwrap();
            unpacker.write_slab(0, b"CORRUPT_SLABS").unwrap();
            // Drop without commit() (simulating integrity failure during extraction)
        }
        assert_eq!(fs::read(&target).unwrap(), b"ORIGINAL_DATA");
        let leftovers: Vec<_> = fs::read_dir(&stage_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".cg_unpack_tmp_")
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    // [#10] Unix ownership preservation rejects unachievable uid/gid mismatch without proceeding
    #[cfg(unix)]
    {
        let own_tmp = dir.join("own_check.tmp");
        let f = fs::File::create(&own_tmp).unwrap();
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            let err = crate::archiver::unix_preserve_dest_restrictions(
                &f,
                0, // root uid cannot be set by unprivileged user
                0,
                0o600,
                None,
                "secret.dat",
            )
            .unwrap_err();
            assert!(
                format!("{:#}", err).contains("failed preserving ownership"),
                "expected ownership preservation failure, got: {:#}",
                err
            );
        }
    }

    // [#19][#22][Pass9 #12/#17][Pass10 #20/#21] Init guidance warns about CRUSHGRID_TOKEN override (with unset command),
    // avoids wildcard bind for auth-only, quotes IPv6 bind args, warns to stop running workers on --force overwrite,
    // and never assumes IPv4 wildcard for DNS hostnames.
    {
        use crate::resource::RemoteBindFamily;
        let conf_path = Path::new("/tmp/test_cluster.conf");
        let auth_only_msg = format_init_guidance(
            conf_path,
            &[
                (RemoteBindFamily::Ipv4, "7878".into()),
                (RemoteBindFamily::Ipv6, "7879".into()),
                (RemoteBindFamily::Hostname, "7880".into()),
            ],
            SecurityMode::AuthOnly,
            false,
            true,
            false,
            false,
        );
        assert!(
            !auth_only_msg.contains("0.0.0.0"),
            "auth-only must never print 0.0.0.0 wildcard"
        );
        assert!(
            !auth_only_msg.contains("[::]"),
            "auth-only must never print [::] wildcard"
        );
        assert!(auth_only_msg.contains("<YOUR_VPN_IP>:7878"));
        assert!(auth_only_msg.contains("[<YOUR_VPN_IPV6>]:7879"));
        assert!(auth_only_msg.contains("<YOUR_VPN_ADDR>:7880"));
        assert!(
            auth_only_msg.contains("overrides the generated file token")
                && auth_only_msg.contains("unset CRUSHGRID_TOKEN"),
            "expected explicit coordinator token override warning with unset command, got:\n{}",
            auth_only_msg
        );
        assert!(
            auth_only_msg.contains("crushgrid probe --cluster"),
            "expected explicit --cluster probe guidance, got:\n{}",
            auth_only_msg
        );

        let aead_msg = format_init_guidance(
            conf_path,
            &[
                (RemoteBindFamily::Ipv4, "7878".into()),
                (RemoteBindFamily::Ipv6, "7879".into()),
            ],
            SecurityMode::Aead,
            true,
            false,
            false,
            true,
        );
        assert!(aead_msg.contains("0.0.0.0:7878"));
        assert!(
            aead_msg.contains("'[::]:7879'"),
            "IPv6 bind arg must be shell-quoted for zsh NOMATCH safety, got:\n{}",
            aead_msg
        );
        assert!(
            aead_msg.contains("Stop any already-running `crushgrid worker`"),
            "init --force overwrite must tell operators to stop already-running workers, got:\n{}",
            aead_msg
        );
        assert!(!aead_msg.contains("--allow-auth-only"));

        let dns_aead_msg = format_init_guidance(
            conf_path,
            &[(RemoteBindFamily::Hostname, "7878".into())],
            SecurityMode::Aead,
            true,
            false,
            false,
            false,
        );
        assert!(dns_aead_msg.contains("crushgrid worker --bind <BIND_ADDR>:7878"));
        assert!(!dns_aead_msg.contains("crushgrid worker --bind 0.0.0.0:7878"));
    }

    // [#21] Write-and-reload test for IPv6 zone containing `#` (`lan#2`) and ordinary zone (`eth0`)
    {
        let zone_conf = dir.join("zone_hash.conf");
        let peers = vec![
            "[fe80::1%lan#2]:7878".to_string(),
            "[fe80::1%eth0]:7878".to_string(),
        ];
        run_init_wizard(Some(&zone_conf), Some(&peers), "aead", false).unwrap();
        let loaded = load_cluster_file(&zone_conf).unwrap();
        assert_eq!(loaded.nodes.len(), 3);
        let p_hash = NodeSpec::parse(&loaded.nodes[1]).unwrap();
        assert_eq!(p_hash.target, "[fe80::1%lan#2]:7878");
        let p_eth0 = NodeSpec::parse(&loaded.nodes[2]).unwrap();
        assert_eq!(p_eth0.target, "[fe80::1%eth0]:7878");
    }

    // [#23] NL `extract bundle to ./restored` reserves `./restored` before selecting input even when both exist
    {
        let nl_dir = dir.join("nl_extract_to");
        fs::create_dir_all(nl_dir.join("restored")).unwrap();
        fs::write(nl_dir.join("bundle"), b"fake_archive").unwrap();
        let parsed = crate::nl::parse_natural_tokens_in_dir(
            &["extract bundle to ./restored".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(parsed, vec!["unpack", "bundle", "-o", "./restored"]);
        // Purpose clauses on compress stay out of output parsing
        let comp_purpose = crate::nl::parse_natural_tokens_in_dir(
            &["compress ./restored to save space".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(comp_purpose, vec!["pack", "./restored"]);
    }

    // [#24] Oversized generated cluster config is rejected before publishing (even with --force)
    {
        let big_conf = dir.join("existing_good.conf");
        fs::write(&big_conf, "node = local:threads=auto\n").unwrap();
        // ~35 bytes per peer -> 35_000 peers exceeds MAX_CLUSTER_CONFIG_BYTES (1 MiB)
        let too_many: Vec<String> = (0..(MAX_CLUSTER_CONFIG_BYTES / 28))
            .map(|i| format!("10.0.{}.{}:7878", (i / 250) % 250, (i % 250) + 1))
            .collect();
        let err = run_init_wizard(Some(&big_conf), Some(&too_many), "aead", true).unwrap_err();
        assert!(format!("{:#}", err).contains("exceeds maximum allowed size"));
        assert_eq!(
            fs::read_to_string(&big_conf).unwrap(),
            "node = local:threads=auto\n",
            "existing working config must not be replaced by oversized config"
        );
    }

    // [#26] Reject duplicate `local` node specs consistently across `--local`, `--node`, and `--local-threads`
    {
        let dup_err = crate::resolve_cluster(
            None,
            false,
            &["local:threads=4".into(), "local:threads=8".into()],
            None,
            "",
            None,
            None,
            None,
            None,
            Some("1"),
            2,
        )
        .err()
        .expect("duplicate local entries must be rejected");
        assert!(format!("{:#}", dup_err).contains("duplicate 'local'"));

        let dup_local_flag = crate::resolve_cluster(
            None,
            true,
            &["local:threads=4".into(), "local:threads=8".into()],
            None,
            "",
            None,
            None,
            None,
            None,
            Some("1"),
            2,
        )
        .err()
        .expect("duplicate local entries with --local must also be rejected");
        assert!(format!("{:#}", dup_local_flag).contains("duplicate 'local'"));
    }

    // [#3] Short slab read (file shrank from 128 KiB to 96 KiB) fails with input-changed error,
    // while a valid 96 KiB partial final slab with matching planned size succeeds cleanly.
    {
        let shrink_src = dir.join("shrink_96k.bin");
        let shrink_arc = dir.join("shrink_fail.sqz");
        let partial_arc = dir.join("partial_ok.sqz");
        fs::write(&shrink_src, vec![0x42u8; 96 * 1024]).unwrap();
        let local_only = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        fn mk_params<'a>(
            src: &'a Path,
            out: &'a Path,
            nodes: &'a [crate::resource::ProbedNode],
        ) -> CompressParams<'a> {
            CompressParams {
                input_path: src,
                output_path: out,
                allow_overwrite: true,
                codec: CodecId::Zstd,
                level: 1,
                explicit_level: Some(1),
                preset: Preset::Fast,
                auto_codec: false,
                format: ContainerFormat::Sqz,
                block_size: Some(64 * 1024),
                mem_limit_bytes: 128 * 1024 * 1024,
                security: SecurityMode::Aead,
                schedule: ScheduleMode::LocalOnly,
                wire_codec: crate::protocol::WireCodec::Auto,
                hedge: false,
                dedup: false,
                entropy_bypass: false,
                token: "",
                nodes,
                quiet: true,
            }
        }
        let shrink_err = format!(
            "{:#}",
            crate::scheduler::test_run_compress_with_declared_size(
                mk_params(&shrink_src, &shrink_arc, &local_only),
                fs::File::open(&shrink_src).unwrap(),
                128 * 1024,
            )
            .unwrap_err()
        );
        assert!(
            shrink_err.contains("input changed while reading"),
            "expected input-changed error on short slab read, got: {}",
            shrink_err
        );
        // Valid 96 KiB file with 64 KiB slabs has planned 32 KiB final slab and must succeed.
        crate::scheduler::test_run_compress_with_declared_size(
            mk_params(&shrink_src, &partial_arc, &local_only),
            fs::File::open(&shrink_src).unwrap(),
            96 * 1024,
        )
        .unwrap();
        let m = read_manifest(&mut fs::File::open(&partial_arc).unwrap()).unwrap();
        assert_eq!(m.total_orig_size, 96 * 1024);
        assert_eq!(m.entries.len(), 2);
    }
}

#[test]
fn test_pass9_audit_regressions() {
    use std::io::Write;
    let dir = temp_test_dir("pass9_regressions");

    // [#1] Valid .zst seekable frame exceeding CrushGrid's 128 MiB limit reports unsupported size, NOT "corrupted"
    {
        let oversized_zst = dir.join("oversized_frame.zst");
        let target_decomp_len: usize = 128 * 1024 * 1024 + 1;
        let mut frame_bytes = Vec::new();
        {
            let mut cctx = zstd_safe::CCtx::create();
            cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(1))
                .unwrap();
            cctx.set_pledged_src_size(Some(target_decomp_len as u64))
                .unwrap();
            let zero_chunk = vec![0u8; 1024 * 1024];
            let mut out_chunk = vec![0u8; 64 * 1024];
            for _ in 0..128 {
                let mut in_buf = zstd_safe::InBuffer::around(&zero_chunk);
                while in_buf.pos < in_buf.src.len() {
                    let mut out_buf = zstd_safe::OutBuffer::around(&mut out_chunk);
                    cctx.compress_stream2(
                        &mut out_buf,
                        &mut in_buf,
                        zstd_sys::ZSTD_EndDirective::ZSTD_e_continue,
                    )
                    .unwrap();
                    frame_bytes.extend_from_slice(out_buf.as_slice());
                }
            }
            let mut tail_in = zstd_safe::InBuffer::around(&[0u8; 1]);
            loop {
                let mut out_buf = zstd_safe::OutBuffer::around(&mut out_chunk);
                let rem = cctx
                    .compress_stream2(
                        &mut out_buf,
                        &mut tail_in,
                        zstd_sys::ZSTD_EndDirective::ZSTD_e_end,
                    )
                    .unwrap();
                frame_bytes.extend_from_slice(out_buf.as_slice());
                if rem == 0 {
                    break;
                }
            }
        }
        assert_eq!(
            zstd_safe::get_frame_content_size(&frame_bytes).unwrap(),
            Some(target_decomp_len as u64),
            "fixture must be a genuinely valid Zstd frame decoding to exactly 128 MiB + 1 byte"
        );
        let mut f = fs::File::create(&oversized_zst).unwrap();
        f.write_all(&frame_bytes).unwrap();
        // Skippable frame header: magic 0x184D2A5E + payload size (8 + 9 = 17)
        f.write_all(&0x184D_2A5Eu32.to_le_bytes()).unwrap();
        f.write_all(&17u32.to_le_bytes()).unwrap();
        // Entry: exact compressed length + exact decoded length (128 MiB + 1 > 128 MiB limit)
        f.write_all(&(frame_bytes.len() as u32).to_le_bytes())
            .unwrap();
        f.write_all(&(target_decomp_len as u32).to_le_bytes())
            .unwrap();
        // Footer: num_frames=1, flags=0, magic=0x8F92EAB1
        f.write_all(&1u32.to_le_bytes()).unwrap();
        f.write_all(&[0u8]).unwrap();
        f.write_all(&0x8F92_EAB1u32.to_le_bytes()).unwrap();
        drop(f);
        let err = format!(
            "{:#}",
            read_manifest(&mut fs::File::open(&oversized_zst).unwrap()).unwrap_err()
        );
        assert!(
            err.contains("unsupported .zst seekable frame") && !err.contains("corrupted"),
            "expected unsupported frame size error (not corrupted), got: {}",
            err
        );
    }

    // [#2] BudgetGuard::shrink_to releases excess reservation immediately for blocked waiters
    {
        use crate::pool::ByteBudget;
        let b = ByteBudget::new(100);
        let mut g = b.acquire(90).unwrap();
        assert_eq!(g.bytes(), 90);
        let (tx, rx) = std::sync::mpsc::channel();
        let b2 = b.clone();
        let t = thread::spawn(move || {
            let ok = b2.acquire(70).is_some();
            let _ = tx.send(ok);
        });
        assert!(b.wait_until_waiting(1, std::time::Duration::from_secs(2)));
        g.shrink_to(25);
        assert_eq!(g.bytes(), 25);
        match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(ok) => assert!(ok),
            Err(e) => {
                b.cancel();
                let _ = t.join();
                panic!("waiter was not woken after shrink_to: {}", e);
            }
        }
        t.join().unwrap();
    }

    // [#4] Remote-only decompression of an all-Raw archive succeeds even if the remote worker disconnects mid-session
    {
        let tok = "Pass9RawRemoteToken123456!";
        let src_bin = dir.join("raw_src.bin");
        let raw_arc = dir.join("raw_src.sqz");
        let out_bin = dir.join("raw_out.bin");
        let payload = vec![0xA5u8; 64 * 1024];
        fs::write(&src_bin, &payload).unwrap();
        let local_only = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        run_compress(CompressParams {
            input_path: &src_bin,
            output_path: &raw_arc,
            allow_overwrite: true,
            codec: CodecId::Raw,
            level: 1,
            explicit_level: Some(1),
            preset: Preset::Fast,
            auto_codec: false,
            format: ContainerFormat::Sqz,
            block_size: Some(32 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &local_only,
            quiet: true,
        })
        .unwrap();
        // Start a remote worker, probe it, then stop AND join it so its listener is guaranteed dropped
        // before decompressing an all-Raw archive (needs zero remote tasks).
        let (addr, stop, worker_handle) =
            crate::worker::spawn_test_worker(tok.to_string(), 2, 256 * 1024 * 1024);
        let spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr)).unwrap();
        let probed = probe_nodes(&[spec], tok, SecurityMode::Aead);
        assert!(probed[0].reachable);
        stop.store(true, std::sync::atomic::Ordering::Release);
        worker_handle.join().unwrap();
        assert!(
            TcpStream::connect(addr).is_err(),
            "worker listener must be closed after joining spawn_test_worker"
        );
        run_decompress(DecompressParams {
            input_path: &raw_arc,
            output_path: &out_bin,
            allow_overwrite: true,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            verify: true,
            token: tok,
            nodes: &probed,
            quiet: true,
        })
        .unwrap();
        assert_eq!(fs::read(&out_bin).unwrap(), payload);
    }

    // [#6] Newly created explicit dest_root is removed on rollback, while pre-existing dest_root is preserved
    {
        let fresh_root = dir.join("fresh_explicit_root");
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "sub/a.bin".into(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        {
            let unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&fresh_root, &ents, 5, true).unwrap();
            unpacker.write_slab(0, b"hello").unwrap();
            // Drop without commit -> rollback must remove file, sub/, AND fresh_root itself
        }
        assert!(
            !fresh_root.exists(),
            "newly created explicit dest_root must be removed on rollback"
        );

        let existing_root = dir.join("existing_explicit_root");
        fs::create_dir_all(&existing_root).unwrap();
        {
            let unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&existing_root, &ents, 5, true)
                    .unwrap();
            unpacker.write_slab(0, b"hello").unwrap();
        }
        assert!(
            existing_root.exists(),
            "pre-existing dest_root must be preserved on rollback"
        );
        assert!(
            !existing_root.join("sub").exists(),
            "newly created subdirs inside pre-existing root must still roll back"
        );
    }

    // [#5][#7][#8][#10] Unix: mode-0444 overwrite past fd_budget (ReopenComps), rollback identity check,
    // atomic multi-file commit rollback on second-file mismatch, and world-writable dir refusal.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // [#8] Mode-0444 overwrite succeeds even with fd_budget=0 (ReopenComps) and restores 0444 on commit
        let ro_dir = dir.join("ro_reopen");
        fs::create_dir_all(&ro_dir).unwrap();
        let ro_target = ro_dir.join("readonly.dat");
        fs::write(&ro_target, b"OLD_DATA").unwrap();
        fs::set_permissions(&ro_target, fs::Permissions::from_mode(0o444)).unwrap();
        let ro_ents = vec![crate::container::PackedFileEntry {
            rel_path: "readonly.dat".into(),
            stream_offset: 0,
            size: 8,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut ro_unpacker = crate::archiver::MultiFileUnpacker::prepare_with_fd_budget(
            &ro_dir, &ro_ents, 8, true, 0,
        )
        .unwrap();
        ro_unpacker.write_slab(0, b"NEW_DATA").unwrap();
        ro_unpacker.commit().unwrap();
        assert_eq!(fs::read(&ro_target).unwrap(), b"NEW_DATA");
        let mode = fs::metadata(&ro_target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o444,
            "readonly target mode 0444 must be restored after ReopenComps commit"
        );
        let _ = fs::set_permissions(&ro_target, fs::Permissions::from_mode(0o600));

        // [#10] Multi-file overwrite commit rolls back already-published file A when file B fails identity verification
        let atomic_dir = dir.join("atomic_multi_commit");
        fs::create_dir_all(&atomic_dir).unwrap();
        let fa = atomic_dir.join("a.txt");
        let fb = atomic_dir.join("b.txt");
        fs::write(&fa, b"ORIG_A").unwrap();
        fs::write(&fb, b"ORIG_B").unwrap();
        let multi_ents = vec![
            crate::container::PackedFileEntry {
                rel_path: "a.txt".into(),
                stream_offset: 0,
                size: 6,
                mtime_secs: 0,
                is_dir: false,
            },
            crate::container::PackedFileEntry {
                rel_path: "b.txt".into(),
                stream_offset: 6,
                size: 6,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        {
            let mut u =
                crate::archiver::MultiFileUnpacker::prepare(&atomic_dir, &multi_ents, 12, true)
                    .unwrap();
            u.write_slab(0, b"NEW__ANEW__B").unwrap();
            // Replace b.txt with a brand-new inode before commit so file B fails identity verification
            let fb_new = atomic_dir.join("b_replaced.txt");
            fs::write(&fb_new, b"EXT__B").unwrap();
            fs::rename(&fb_new, &fb).unwrap();
            let err = u.commit().unwrap_err();
            assert!(
                format!("{:#}", err).contains("changed before overwrite commit"),
                "expected identity mismatch error on b.txt, got: {:#}",
                err
            );
        }
        assert_eq!(
            fs::read(&fa).unwrap(),
            b"ORIG_A",
            "file A must be rolled back to ORIG_A when file B fails commit"
        );
        assert_eq!(
            fs::read(&fb).unwrap(),
            b"EXT__B",
            "externally replaced file B must remain untouched"
        );

        // [#7] Rollback must NOT unlink an owned staging inode if it was externally replaced with a different inode
        let rb_dir = dir.join("rollback_inode_check");
        fs::create_dir_all(&rb_dir).unwrap();
        let rb_ents = vec![crate::container::PackedFileEntry {
            rel_path: "fresh.txt".into(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        let stage_path = {
            let u =
                crate::archiver::MultiFileUnpacker::prepare(&rb_dir, &rb_ents, 5, true).unwrap();
            u.write_slab(0, b"FIRST").unwrap();
            let stage_entry = fs::read_dir(&rb_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(".cg_unpack_tmp_"))
                })
                .expect("expected unpacker staging file in rb_dir");
            let ext = rb_dir.join("ext_fresh.txt");
            fs::write(&ext, b"KEEP_ME").unwrap();
            fs::rename(&ext, &stage_entry).unwrap();
            // Drop without commit -> rollback sees different inode at staging path and must leave KEEP_ME untouched!
            stage_entry
        };
        assert_eq!(fs::read(&stage_path).unwrap(), b"KEEP_ME");

        // [#5] World-writable destination directory (0777) is rejected before staging/unpack
        let ww_dir = dir.join("world_writable");
        fs::create_dir_all(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let ww_err = crate::archiver::MultiFileUnpacker::prepare(&ww_dir, &rb_ents, 5, true)
            .err()
            .expect("world-writable destination must be rejected");
        let _ = fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o700));
        assert!(
            format!("{:#}", ww_err).contains("world-writable"),
            "expected world-writable security error, got: {:#}",
            ww_err
        );
    }

    // [#11] NL `compress report as backup.sqz` reserves `backup.sqz` before input selection even when both exist
    {
        let nl_dir = dir.join("nl_as_output");
        fs::create_dir_all(&nl_dir).unwrap();
        fs::write(nl_dir.join("report"), b"report_data").unwrap();
        fs::write(nl_dir.join("backup.sqz"), b"old_backup").unwrap();
        let parsed = crate::nl::parse_natural_tokens_in_dir(
            &["compress report as backup.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(parsed, vec!["compress", "report", "-o", "backup.sqz"]);

        // `as small as possible` must still select preset rather than treating `small` as output
        let preset_parsed = crate::nl::parse_natural_tokens_in_dir(
            &["compress report as small as possible".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(preset_parsed, vec!["compress", "report", "--preset", "max"]);
    }

    // [#13] read_bounded_peer_line rejects oversized newline-free input without unbounded allocation
    {
        let big = vec![b'a'; 128];
        let mut cursor = std::io::Cursor::new(big);
        let err = crate::resource::read_bounded_peer_line(&mut cursor, 64).unwrap_err();
        assert!(format!("{:#}", err).contains("exceeds maximum allowed size"));

        let mut ok_cur = std::io::Cursor::new(b"10.0.0.1:7878\n".to_vec());
        let line = crate::resource::read_bounded_peer_line(&mut ok_cur, 64).unwrap();
        assert_eq!(line, "10.0.0.1:7878\n");
    }

    // [#15] load_cluster_file (format v2) rejects unterminated quoted values and trailing junk after closing quotes
    {
        let bad_unterm = dir.join("bad_unterm.conf");
        fs::write(
            &bad_unterm,
            "# crushgrid-config-format: 2\nnode = local:threads=2\ntoken = \"secret # prod\n",
        )
        .unwrap();
        let err1 = format!("{:#}", load_cluster_file(&bad_unterm).unwrap_err());
        assert!(
            err1.contains("unterminated double-quoted value") && err1.contains("line 3"),
            "got: {}",
            err1
        );

        let bad_trail = dir.join("bad_trail.conf");
        fs::write(
            &bad_trail,
            "# crushgrid-config-format: 2\nnode = local:threads=2\ntoken = \"secret\" junk\n",
        )
        .unwrap();
        let err2 = format!("{:#}", load_cluster_file(&bad_trail).unwrap_err());
        assert!(
            err2.contains("unexpected trailing characters") && err2.contains("line 3"),
            "got: {}",
            err2
        );

        let ok_quoted = dir.join("ok_quoted.conf");
        fs::write(
            &ok_quoted,
            "node = local:threads=2\ntoken = \"secret # prod\" # inline comment\n",
        )
        .unwrap();
        let cfg = load_cluster_file(&ok_quoted).unwrap();
        assert_eq!(cfg.token.as_deref(), Some("secret # prod"));
    }
}

#[test]
fn test_pass10_audit_regressions() {
    use std::io::Write as _;
    let dir = temp_test_dir("pass10_regressions");

    // [#1][#3][#6][#9] Unix archiver security & FD-bounded commit tests
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // [#1] Changing existing file mode 0644 -> 0600 on the same inode during extraction MUST fail commit
        let perm_dir = dir.join("perm_toctou");
        fs::create_dir_all(&perm_dir).unwrap();
        let target = perm_dir.join("secret.txt");
        fs::write(&target, b"OLD_SECRET").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "secret.txt".into(),
            stream_offset: 0,
            size: 10,
            mtime_secs: 0,
            is_dir: false,
        }];
        {
            let mut u =
                crate::archiver::MultiFileUnpacker::prepare(&perm_dir, &ents, 10, true).unwrap();
            u.write_slab(0, b"NEW_SECRET").unwrap();
            // Owner tightens permissions on same inode during extraction
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            let err = format!("{:#}", u.commit().unwrap_err());
            assert!(
                err.contains("access restrictions changed before overwrite commit"),
                "expected restriction-change rejection, got: {}",
                err
            );
        }
        assert_eq!(fs::read(&target).unwrap(), b"OLD_SECRET");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // [#3] Controlled publish-phase failure on file B AFTER file A has already been published rolls A back to ORIG_A
        let pub_rb_dir = dir.join("publish_phase_rollback");
        fs::create_dir_all(&pub_rb_dir).unwrap();
        let fa = pub_rb_dir.join("a.txt");
        let fb = pub_rb_dir.join("b.txt");
        fs::write(&fa, b"ORIG_A").unwrap();
        fs::write(&fb, b"ORIG_B").unwrap();
        let orig_a_ino = fs::metadata(&fa).unwrap().ino();
        let multi_ents = vec![
            crate::container::PackedFileEntry {
                rel_path: "a.txt".into(),
                stream_offset: 0,
                size: 6,
                mtime_secs: 0,
                is_dir: false,
            },
            crate::container::PackedFileEntry {
                rel_path: "b.txt".into(),
                stream_offset: 6,
                size: 6,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        {
            let mut u =
                crate::archiver::MultiFileUnpacker::prepare(&pub_rb_dir, &multi_ents, 12, true)
                    .unwrap();
            u.write_slab(0, b"NEW__ANEW__B").unwrap();
            let err = format!(
                "{:#}",
                u.commit_with_fail_on_publish_index(Some(1)).unwrap_err()
            );
            assert!(
                err.contains("injected publish failure"),
                "unexpected err: {}",
                err
            );
        }
        assert_eq!(
            fs::read(&fa).unwrap(),
            b"ORIG_A",
            "publish-phase rollback must restore file A"
        );
        assert_eq!(
            fs::metadata(&fa).unwrap().ino(),
            orig_a_ino,
            "file A original inode must be restored"
        );
        assert_eq!(
            fs::read(&fb).unwrap(),
            b"ORIG_B",
            "file B must remain untouched"
        );

        // [#6] Rollback MUST NOT remove a created directory or newly created root if externally replaced by a different dir inode
        let dir_id_root = dir.join("dir_id_rollback");
        let sub_ents = vec![crate::container::PackedFileEntry {
            rel_path: "sub/item.txt".into(),
            stream_offset: 0,
            size: 4,
            mtime_secs: 0,
            is_dir: false,
        }];
        {
            let u = crate::archiver::MultiFileUnpacker::prepare(&dir_id_root, &sub_ents, 4, true)
                .unwrap();
            u.write_slab(0, b"DATA").unwrap();
            // Create a sibling directory WHILE `sub` still exists so it is guaranteed a distinct inode,
            // verify distinct identities, then remove original `sub` and move the sibling into place.
            let orig_sub_meta = fs::metadata(dir_id_root.join("sub")).unwrap();
            let orig_sub_id = (orig_sub_meta.dev(), orig_sub_meta.ino());
            let sibling = dir_id_root.join("sub_replacement");
            fs::create_dir(&sibling).unwrap();
            let sib_meta = fs::metadata(&sibling).unwrap();
            assert_ne!(
                (sib_meta.dev(), sib_meta.ino()),
                orig_sub_id,
                "replacement sibling directory must have a distinct inode identity"
            );
            fs::remove_dir_all(dir_id_root.join("sub")).unwrap();
            fs::rename(&sibling, dir_id_root.join("sub")).unwrap();
        }
        assert!(
            dir_id_root.join("sub").is_dir(),
            "externally replaced directory inode must NOT be removed by rollback"
        );
        assert!(
            dir_id_root.is_dir(),
            "parent root containing externally replaced subdir must stay intact"
        );

        // [#9] Unix commit across many distinct subdirectories stays within fd_budget = 1 via bounded reopening
        let fd_dir = dir.join("bounded_commit_fds");
        fs::create_dir_all(&fd_dir).unwrap();
        let mut fd_ents = Vec::new();
        let mut off = 0u64;
        for i in 0..12 {
            let sd = fd_dir.join(format!("d{}", i));
            fs::create_dir_all(&sd).unwrap();
            fs::write(sd.join("f.bin"), b"OLD!").unwrap();
            fd_ents.push(crate::container::PackedFileEntry {
                rel_path: format!("d{}/f.bin", i),
                stream_offset: off,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            });
            off += 4;
        }
        let mut u_fd = crate::archiver::MultiFileUnpacker::prepare_with_fd_budget(
            &fd_dir, &fd_ents, off, true, 1,
        )
        .unwrap();
        let new_stream = b"NEW!".repeat(12);
        u_fd.write_slab(0, &new_stream).unwrap();
        u_fd.commit().unwrap();
        assert!(
            u_fd.last_commit_peak_parent_dirs() <= 1,
            "expected peak live parent directory handles <= 1 for fd_budget=1, got {}",
            u_fd.last_commit_peak_parent_dirs()
        );
        for i in 0..12 {
            assert_eq!(
                fs::read(fd_dir.join(format!("d{}/f.bin", i))).unwrap(),
                b"NEW!"
            );
        }
    }

    // [#7] Bound aggregate manifest memory (stored + decoded + Vec<PackedFileEntry> + path strings) in both writer & reader
    {
        let err = format!(
            "{:#}",
            crate::container::check_manifest_memory_budget(
                10 * 1024 * 1024,
                205_000_008,
                5_000_000,
                60_000_000,
            )
            .unwrap_err()
        );
        assert!(
            err.contains("aggregate memory") && err.contains("exceeds safety cap"),
            "expected aggregate manifest memory error, got: {}",
            err
        );
        assert!(crate::container::check_manifest_memory_budget(1024, 4096, 50, 1024).is_ok());
    }

    // [#12] Failed compression leaves NO partial archive at output_path
    {
        let shrink_src = dir.join("stage_fail_src.bin");
        let staged_arc = dir.join("must_not_exist.sqz");
        fs::write(&shrink_src, vec![0x77u8; 32 * 1024]).unwrap();
        let local_only = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        let err = crate::scheduler::test_run_compress_with_declared_size(
            CompressParams {
                input_path: &shrink_src,
                output_path: &staged_arc,
                allow_overwrite: false,
                codec: CodecId::Zstd,
                level: 1,
                explicit_level: Some(1),
                preset: Preset::Fast,
                auto_codec: false,
                format: ContainerFormat::Sqz,
                block_size: Some(16 * 1024),
                mem_limit_bytes: 64 * 1024 * 1024,
                security: SecurityMode::Aead,
                schedule: ScheduleMode::LocalOnly,
                wire_codec: crate::protocol::WireCodec::Auto,
                hedge: false,
                dedup: false,
                entropy_bypass: false,
                token: "",
                nodes: &local_only,
                quiet: true,
            },
            fs::File::open(&shrink_src).unwrap(),
            64 * 1024,
        )
        .unwrap_err();
        assert!(format!("{:#}", err).contains("input changed while reading"));
        assert!(
            !staged_arc.exists(),
            "failed compression must NOT leave an incomplete archive at final output path"
        );
    }

    // [#14] ByteBudget::try_acquire refuses oversubscription without blocking and succeeds when free
    {
        use crate::pool::ByteBudget;
        let b = ByteBudget::new(100);
        let g1 = b.acquire(70).unwrap();
        assert!(
            b.try_acquire(40).is_none(),
            "try_acquire must refuse when used+need > max_bytes"
        );
        let g2 = b
            .try_acquire(30)
            .expect("try_acquire must succeed when fitting exactly");
        assert!(b.try_acquire(1).is_none());
        drop(g1);
        drop(g2);
        assert!(b.try_acquire(100).is_some());
    }

    // [#15] Single-file decompress with allow_overwrite: true preserves existing target on whole-file BLAKE3 mismatch
    {
        let src = dir.join("verify_src.bin");
        let arc = dir.join("verify_bad_b3.sqz");
        let dst = dir.join("existing_dst.bin");
        fs::write(&src, b"VALID_ARCHIVE_CONTENT_1234567890").unwrap();
        fs::write(&dst, b"KEEP_EXISTING_TARGET").unwrap();
        let local_only = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        run_compress(CompressParams {
            input_path: &src,
            output_path: &arc,
            allow_overwrite: true,
            codec: CodecId::Zstd,
            level: 1,
            explicit_level: Some(1),
            preset: Preset::Fast,
            auto_codec: false,
            format: ContainerFormat::Sqz,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &local_only,
            quiet: true,
        })
        .unwrap();
        // Corrupt whole-file BLAKE3 byte in SQZ header (offset 32..64) while leaving slab XXH3 valid
        let mut raw_arc = fs::read(&arc).unwrap();
        raw_arc[40] ^= 0xFF;
        fs::write(&arc, &raw_arc).unwrap();
        let err = format!(
            "{:#}",
            run_decompress(DecompressParams {
                input_path: &arc,
                output_path: &dst,
                allow_overwrite: true,
                mem_limit_bytes: 64 * 1024 * 1024,
                security: SecurityMode::Aead,
                schedule: ScheduleMode::LocalOnly,
                wire_codec: crate::protocol::WireCodec::Auto,
                hedge: false,
                verify: true,
                token: "",
                nodes: &local_only,
                quiet: true,
            })
            .unwrap_err()
        );
        assert!(
            err.contains("BLAKE3 mismatch"),
            "expected BLAKE3 mismatch, got: {}",
            err
        );
        assert_eq!(
            fs::read(&dst).unwrap(),
            b"KEEP_EXISTING_TARGET",
            "failed single-file extraction MUST preserve pre-existing destination file untouched"
        );
    }

    // [#16][Pass11 #6] Post-handshake probe exchange enforces deadline when a worker stalls after receiving ProbeReq
    {
        let tok = "Pass10ProbeStallToken12345!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let saw_probe_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_probe_req_srv = saw_probe_req.clone();
        let caps = WorkerCaps {
            hostname: "stall-node".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 4,
            max_threads: 4,
            avail_mem_mb: 2048,
            max_mem_mb: 1024,
        };
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (mut cipher, _, _, _) = server_handshake(&mut s, tok, false, &caps).unwrap();
            let mut req_buf = Vec::new();
            let hdr = cipher
                .read_frame_into(&mut s, &mut req_buf, 1024 * 1024)
                .unwrap();
            assert_eq!(hdr.msg_type, crate::protocol::MsgType::ProbeReq);
            saw_probe_req_srv.store(true, std::sync::atomic::Ordering::Release);
            // Hold connection open without answering ProbeReq until test finishes
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        });
        let spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr)).unwrap();
        let t0 = std::time::Instant::now();
        let probed = crate::scheduler::probe_single_node_with_timeout(
            spec,
            tok,
            SecurityMode::Aead,
            std::time::Duration::from_millis(250),
        );
        let elapsed = t0.elapsed();
        let _ = done_tx.send(());
        srv.join().unwrap();
        assert!(
            saw_probe_req.load(std::sync::atomic::Ordering::Acquire),
            "mock server must complete handshake and receive ProbeReq before stalling"
        );
        assert!(
            !probed.reachable,
            "stalled post-handshake probe must return unreachable"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "post-handshake probe deadline must expire promptly (took {:?})",
            elapsed
        );
    }

    // [#17] Remote worker with default max_frame_bytes admits seekable .zst frame > 64 MiB (e.g. 66 MiB decoded)
    {
        let tok = "Pass10ZstSeekable66MToken!";
        let (addr, stop, wh) =
            crate::worker::spawn_test_worker(tok.to_string(), 2, 512 * 1024 * 1024);
        let spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr)).unwrap();
        let probed = probe_nodes(&[spec], tok, SecurityMode::Aead);
        assert!(probed[0].reachable);
        const SIZE_66M: usize = 66 * 1024 * 1024;
        let payload = vec![0x3Cu8; SIZE_66M];
        let zst_frame = compress_block(CodecId::Zstd, 1, &payload).unwrap();
        drop(payload);
        let zst_66m = dir.join("frame_66m.zst");
        let out_66m = dir.join("frame_66m.out");
        {
            let mut f = fs::File::create(&zst_66m).unwrap();
            f.write_all(&zst_frame).unwrap();
            f.write_all(&0x184D_2A5Eu32.to_le_bytes()).unwrap();
            f.write_all(&17u32.to_le_bytes()).unwrap();
            f.write_all(&(zst_frame.len() as u32).to_le_bytes())
                .unwrap();
            f.write_all(&(SIZE_66M as u32).to_le_bytes()).unwrap();
            f.write_all(&1u32.to_le_bytes()).unwrap();
            f.write_all(&[0u8]).unwrap();
            f.write_all(&0x8F92_EAB1u32.to_le_bytes()).unwrap();
        }
        for wc in [
            crate::protocol::WireCodec::Lz4,
            crate::protocol::WireCodec::Zstd1,
        ] {
            run_decompress(DecompressParams {
                input_path: &zst_66m,
                output_path: &out_66m,
                allow_overwrite: true,
                mem_limit_bytes: 512 * 1024 * 1024,
                security: SecurityMode::Aead,
                schedule: ScheduleMode::ForceAll,
                wire_codec: wc,
                hedge: false,
                verify: false,
                token: tok,
                nodes: &probed,
                quiet: true,
            })
            .unwrap();
            assert_eq!(fs::metadata(&out_66m).unwrap().len(), SIZE_66M as u64);
            // Verify every decoded byte in bounded 256 KiB chunks (not just length!)
            use std::io::Read as _;
            let mut rf = fs::File::open(&out_66m).unwrap();
            let mut chunk = vec![0u8; 256 * 1024];
            let mut total_checked = 0usize;
            loop {
                let n = rf.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                assert!(
                    chunk[..n].iter().all(|&b| b == 0x3C),
                    "decoded 66 MiB output corrupted around byte {} for {:?}",
                    total_checked,
                    wc
                );
                total_checked += n;
            }
            assert_eq!(total_checked, SIZE_66M);
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        wh.join().unwrap();
    }

    // [#18][#19] NL output operand `"exclude"` is not parsed as exclude cue, and bare `output <dest>` is reserved before input selection
    {
        let nl_dir = dir.join("nl_pass10");
        fs::create_dir_all(nl_dir.join("data")).unwrap();
        fs::write(nl_dir.join("report"), b"r").unwrap();
        fs::write(nl_dir.join("result.sqz"), b"old").unwrap();

        let p1 =
            parse_natural_tokens_in_dir(&["pack ./data into \"exclude\" locally".into()], &nl_dir)
                .unwrap();
        assert_eq!(p1, vec!["pack", "./data", "-o", "exclude", "--local"]);

        let p2 =
            parse_natural_tokens_in_dir(&["compress report output result.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(p2, vec!["compress", "report", "-o", "result.sqz"]);
    }
}

#[test]
fn test_pass11_audit_regressions() {
    use crate::resource::ProbedNode;
    use std::io::Write as _;

    let dir = temp_test_dir("pass11_audit");

    // [#4] Compression setup failure (missing output parent) returns promptly without leaving workers spinning
    {
        let src = dir.join("missing_parent_in.bin");
        fs::write(&src, vec![0x42u8; 64 * 1024]).unwrap();
        let missing_out = dir.join("does_not_exist").join("out.sqz");
        let probed = vec![ProbedNode {
            spec: NodeSpec::local_default(),
            caps: crate::resource::local_worker_caps(Some(2), Some(256 * 1024 * 1024)),
            rtt_ms: 0.0,
            probe_bw_mbps: 9999.0,
            reachable: true,
            error: None,
        }];
        let err = run_compress(CompressParams {
            input_path: &src,
            output_path: &missing_out,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Zstd,
            level: 3,
            explicit_level: None,
            preset: Preset::Balanced,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 256 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "tok",
            nodes: &probed,
            quiet: true,
        })
        .unwrap_err();
        assert!(
            format!("{:#}", err).contains("failed creating staged output"),
            "unexpected missing-parent error: {:#}",
            err
        );
    }

    // [#5][#7] Manifest invalid-UTF8 expansion rejected BEFORE allocation, and writer peak budget checked
    {
        let path_len = 80 * 1024 * 1024usize; // 80 MiB raw, 240 MiB expanded (> 256 MiB aggregate!)
        let mut raw = Vec::with_capacity(8 + 29 + path_len);
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&(path_len as u32).to_le_bytes());
        raw.resize(raw.len() + path_len, 0xFFu8);
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0i64.to_le_bytes());
        raw.push(0u8);
        let comp = compress_block(CodecId::Zstd, 1, &raw).unwrap();
        let mut blob = Vec::with_capacity(8 + comp.len());
        blob.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        blob.extend_from_slice(&comp);
        drop(raw);
        drop(comp);
        let err = crate::container::decode_file_manifest(&blob).unwrap_err();
        assert!(
            format!("{:#}", err).contains("aggregate memory"),
            "expected aggregate memory rejection for 3x invalid UTF-8 expansion, got: {:#}",
            err
        );
    }

    // [#8] Network benchmark exchange enforces deadline when a peer stalls after receiving the benchmark request
    {
        let tok = "Pass11BenchStallToken1234!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_tx, req_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let caps = WorkerCaps {
            hostname: "bench-stall".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 2,
            max_threads: 2,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (rx_cipher, _, _, _) = server_handshake(&mut s, tok, false, &caps).unwrap();
            // Confirm the client actually reached the benchmark exchange by reading the ProbeReq header
            // before intentionally stalling without sending a ProbeResp.
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let (_, hdr) = rx_cipher.read_frame_header(&mut s).unwrap();
            assert_eq!(hdr.msg_type, MsgType::ProbeReq);
            let _ = req_tx.send(());
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(5));
        });
        let spec = NodeSpec::parse(&format!("{}:threads=2,streams=1", addr)).unwrap();
        let t0 = std::time::Instant::now();
        let res = crate::scheduler::run_net_bench_with_timeout(
            &[spec],
            tok,
            SecurityMode::Aead,
            1,
            std::time::Duration::from_millis(600),
        );
        let elapsed = t0.elapsed();
        let _ = done_tx.send(());
        srv.join().unwrap();
        assert!(
            req_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .is_ok(),
            "benchmark mock must observe the ProbeReq before stalling"
        );
        let err_msg = format!(
            "{:#}",
            res.expect_err("stalled benchmark exchange must fail on deadline")
        );
        assert!(
            err_msg.to_ascii_lowercase().contains("timed out"),
            "benchmark stall error must specifically identify a timeout, got: {}",
            err_msg
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "benchmark deadline must trigger promptly (took {:?})",
            elapsed
        );
    }

    // [#9] Staged single-file overwrite preserves restrictive 0600 mode on existing destination
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let src = dir.join("priv_src.bin");
        let dst = dir.join("priv_dst.sqz");
        fs::write(&src, b"sensitive payload for staged overwrite test").unwrap();
        fs::write(&dst, b"old secret").unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        let probed = vec![ProbedNode {
            spec: NodeSpec::local_default(),
            caps: crate::resource::local_worker_caps(Some(1), Some(256 * 1024 * 1024)),
            rtt_ms: 0.0,
            probe_bw_mbps: 9999.0,
            reachable: true,
            error: None,
        }];
        run_compress(CompressParams {
            input_path: &src,
            output_path: &dst,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Zstd,
            level: 3,
            explicit_level: None,
            preset: Preset::Balanced,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 256 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::Auto,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "tok",
            nodes: &probed,
            quiet: true,
        })
        .unwrap();
        let final_mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            final_mode, 0o600,
            "staged single-file overwrite must preserve existing 0600 mode"
        );
    }

    // [#13] Worker rejects over-budget JobReq from 32-byte header BEFORE allocating payload
    {
        let tok = "Pass11WorkerPreBudgetTok!";
        let (addr, stop, wh) =
            crate::worker::spawn_test_worker(tok.to_string(), 2, 16 * 1024 * 1024);
        let mut s = TcpStream::connect(addr).unwrap();
        let (mut cipher, _) = client_handshake(&mut s, tok, SecurityMode::Aead, 0, 2, 16).unwrap();
        let hdr = crate::protocol::FrameHeader {
            msg_type: crate::protocol::MsgType::JobReq,
            codec: CodecId::Zstd as u8,
            level: 1,
            flags: crate::protocol::FLAG_DECOMPRESS | crate::protocol::FLAG_AEAD,
            chunk_id: 99,
            orig_len: 100 * 1024 * 1024,
            payload_len: 100 * 1024 * 1024,
            xxh3: 0,
        };
        s.write_all(&hdr.encode()).unwrap();
        s.flush().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut err_buf = Vec::new();
        let resp_hdr = cipher
            .read_frame_into(&mut s, &mut err_buf, 64 * 1024)
            .unwrap();
        assert_eq!(resp_hdr.msg_type, crate::protocol::MsgType::Error);
        assert_ne!(resp_hdr.flags & crate::protocol::FLAG_ADMISSION_ERR, 0);
        let msg = String::from_utf8_lossy(&err_buf);
        assert!(
            msg.contains("exceeds worker hard memory limit"),
            "expected pre-allocation budget rejection, got: {}",
            msg
        );
        drop(s);
        stop.store(true, std::sync::atomic::Ordering::Release);
        wh.join().unwrap();
    }

    // [#15] Newly created MultiFileUnpacker destination root starts at 0700 during unpack and restores normal umask mode on commit
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fresh_root = dir.join("fresh_extract_root");
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "hello.txt".into(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut unpacker =
            crate::archiver::MultiFileUnpacker::prepare(&fresh_root, &ents, 5, false).unwrap();
        let during_mode = fs::metadata(&fresh_root).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            during_mode, 0o700,
            "extract root must remain 0700 while extraction is in progress"
        );
        unpacker.write_slab(0, b"hello").unwrap();
        unpacker.commit().unwrap();
        let expected_final = (0o777 & !crate::archiver::unix_process_umask()) as u32;
        let after_mode = fs::metadata(&fresh_root).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            after_mode, expected_final,
            "newly created extract root must restore normal umask mode after commit"
        );
    }

    // [#20][#23] NL excludes advance past consumed operand (`excluding skip locally`) and reserve path-like `to ./result.sqz`
    {
        let nl_dir = dir.join("nl_pass11");
        fs::create_dir_all(nl_dir.join("data")).unwrap();
        fs::write(nl_dir.join("README"), b"readme").unwrap();
        fs::write(nl_dir.join("result.sqz"), b"old").unwrap();

        let p1 =
            parse_natural_tokens_in_dir(&["pack ./data excluding skip locally".into()], &nl_dir)
                .unwrap();
        assert_eq!(p1, vec!["pack", "./data", "--exclude", "skip", "--local"]);

        let p2 = parse_natural_tokens_in_dir(
            &["pack ./data excluding skip and excluding cache locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            p2,
            vec![
                "pack",
                "./data",
                "--exclude",
                "skip",
                "--exclude",
                "cache",
                "--local"
            ]
        );

        let p3 = parse_natural_tokens_in_dir(&["compress README to ./result.sqz".into()], &nl_dir)
            .unwrap();
        assert_eq!(p3, vec!["compress", "README", "-o", "./result.sqz"]);

        let p4 = parse_natural_tokens_in_dir(&["compress README to save space".into()], &nl_dir)
            .unwrap();
        assert_eq!(p4, vec!["compress", "README"]);
    }

    // [#21][#22] Untrusted world-writable parent rejected by private config writer; zsh-safe prompt generated
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let world_dir = dir.join("world_cfg_dir");
        fs::create_dir_all(&world_dir).unwrap();
        fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let cfg_path = world_dir.join("cluster.conf");
        let cfg_err = crate::resource::write_private_file_atomic(&cfg_path, b"token = abc\n", true)
            .unwrap_err();
        assert!(
            format!("{:#}", cfg_err).contains("world-writable"),
            "expected world-writable parent rejection for private config, got: {:#}",
            cfg_err
        );
        let msg = crate::resource::format_init_guidance(
            &dir.join("cluster.conf"),
            &[(crate::resource::RemoteBindFamily::Ipv4, "7878".to_string())],
            SecurityMode::Aead,
            false,
            false,
            false,
            false,
        );
        assert!(
            msg.contains("printf 'CRUSHGRID_TOKEN: ' && IFS= read -rs CRUSHGRID_TOKEN")
                && !msg.contains("read -rs -p"),
            "Unix init guidance must emit zsh-compatible token prompt, got:\n{}",
            msg
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass12_audit_regressions() {
    use crate::nl::parse_natural_tokens_in_dir;
    use crate::pool::ByteBudget;
    use crate::protocol::{FrameHeader, MsgType, SecurityMode, StreamCipher, client_handshake};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};

    let dir = temp_test_dir("pass12_audit");

    // [#3] Deep manifest paths (> MAX_MANIFEST_PATH_DEPTH) rejected BEFORE building extraction state
    {
        let deep_path = (0..=crate::archiver::MAX_MANIFEST_PATH_DEPTH)
            .map(|i| format!("d{}", i))
            .collect::<Vec<_>>()
            .join("/");
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: deep_path,
            stream_offset: 0,
            size: 1,
            mtime_secs: 0,
            is_dir: false,
        }];
        let err = format!(
            "{:#}",
            crate::archiver::MultiFileUnpacker::prepare(&dir.join("deep_out"), &ents, 1, false)
                .err()
                .expect("path exceeding MAX_MANIFEST_PATH_DEPTH must fail")
        );
        assert!(
            err.contains("exceeds maximum directory depth"),
            "unexpected deep-path error: {}",
            err
        );
        assert!(
            !dir.join("deep_out").exists(),
            "rejected manifest must not create dest root"
        );
    }

    // [#26] New members are staged under a temp name (invisible at final path before commit) and published on commit
    {
        let stage_new_dir = dir.join("stage_new_member");
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "nested/hello.txt".into(),
            stream_offset: 0,
            size: 11,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut u =
            crate::archiver::MultiFileUnpacker::prepare(&stage_new_dir, &ents, 11, false).unwrap();
        u.write_slab(0, b"HELLO_WORLD").unwrap();
        assert!(
            !stage_new_dir.join("nested/hello.txt").exists(),
            "new member MUST NOT be visible at its final path before commit()"
        );
        u.commit().unwrap();
        assert_eq!(
            fs::read(stage_new_dir.join("nested/hello.txt")).unwrap(),
            b"HELLO_WORLD"
        );
    }

    // [#4][#8] Tightened destination permissions rejected on commit, and no-replace backup restore refuses to overwrite intervening file
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;

        let toctou_dir = dir.join("unix_mode_toctou");
        fs::create_dir_all(&toctou_dir).unwrap();
        let target = toctou_dir.join("secret.txt");
        fs::write(&target, b"OLD_SECRET").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "secret.txt".into(),
            stream_offset: 0,
            size: 10,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut u =
            crate::archiver::MultiFileUnpacker::prepare(&toctou_dir, &ents, 10, true).unwrap();
        u.write_slab(0, b"NEW_SECRET").unwrap();
        // Owner tightens mode from 0644 -> 0600 before commit!
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let err = format!("{:#}", u.commit().unwrap_err());
        assert!(
            err.contains("access restrictions changed"),
            "tightened destination permissions must fail commit, got: {}",
            err
        );
        drop(u);
        assert_eq!(fs::read(&target).unwrap(), b"OLD_SECRET");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // [#8] unix_restore_backup_noreplace must NOT overwrite an intervening file, and succeeds when absent
        let nr_dir = dir.join("unix_noreplace_restore");
        fs::create_dir_all(&nr_dir).unwrap();
        fs::write(nr_dir.join("bak.tmp"), b"ORIGINAL_BACKUP").unwrap();
        fs::write(nr_dir.join("dest.txt"), b"INTERVENING_FILE").unwrap();
        let df = fs::File::open(&nr_dir).unwrap();
        let c_bak = CString::new("bak.tmp").unwrap();
        let c_dst = CString::new("dest.txt").unwrap();
        let occ_err =
            crate::archiver::unix_restore_backup_noreplace(df.as_raw_fd(), &c_bak, &c_dst)
                .expect_err("must not overwrite intervening file");
        assert_eq!(occ_err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(nr_dir.join("dest.txt")).unwrap(),
            b"INTERVENING_FILE"
        );
        assert_eq!(
            fs::read(nr_dir.join("bak.tmp")).unwrap(),
            b"ORIGINAL_BACKUP"
        );

        fs::remove_file(nr_dir.join("dest.txt")).unwrap();
        crate::archiver::unix_restore_backup_noreplace(df.as_raw_fd(), &c_bak, &c_dst).unwrap();
        assert_eq!(
            fs::read(nr_dir.join("dest.txt")).unwrap(),
            b"ORIGINAL_BACKUP"
        );
        assert!(!nr_dir.join("bak.tmp").exists());
    }

    // [#6] Lossy UTF-8 manifest decoding allocates exact expanded capacity (zero doubling)
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u64.to_le_bytes());
        let mut bad_path = vec![b'a'; 1000];
        bad_path.push(0xFF);
        raw.extend_from_slice(&(bad_path.len() as u32).to_le_bytes());
        raw.extend_from_slice(&bad_path);
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.push(0u8);
        let mut blob = (raw.len() as u64).to_le_bytes().to_vec();
        let comp = crate::codec::compress_block(CodecId::Zstd, 3, &raw).unwrap();
        blob.extend_from_slice(&comp);
        let decoded = crate::container::decode_file_manifest(&blob).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].rel_path.len(), 1003);
        assert_eq!(
            decoded[0].rel_path.capacity(),
            1003,
            "lossy manifest path must be allocated at exact expanded_len without capacity doubling"
        );
    }

    // [#13] Per-task remote response cap stays small for 64 KiB tasks while allowing 66 MiB Zstd decompress tasks
    {
        let cap_small =
            crate::scheduler::compute_remote_resp_frame_cap(CodecId::Zstd, false, 64 * 1024);
        assert!(
            cap_small < 1024 * 1024,
            "64 KiB compress task cap must be tight (< 1 MiB), got {}",
            cap_small
        );
        let cap_zst_66m =
            crate::scheduler::compute_remote_resp_frame_cap(CodecId::Zstd, true, 66 * 1024 * 1024);
        assert_eq!(cap_zst_66m, 66 * 1024 * 1024);
    }

    // [#15] Zero-copy vectored StreamCipher::write_frame round-trips both AEAD and AuthOnly frames cleanly
    for mode in [SecurityMode::Aead, SecurityMode::AuthOnly] {
        let key = [0x42u8; 32];
        let mut tx = StreamCipher::new(key, mode, 7, true);
        let mut rx = StreamCipher::new(key, mode, 7, false);
        let mut wire = Vec::new();
        let mut payload = vec![0x5Au8; 131_072];
        let expected = payload.clone();
        tx.write_frame(
            &mut wire,
            FrameHeader {
                msg_type: MsgType::JobResp,
                codec: CodecId::Zstd as u8,
                level: 1,
                flags: 0,
                chunk_id: 42,
                orig_len: 123,
                payload_len: payload.len() as u32,
                xxh3: 0,
            },
            &mut payload,
        )
        .unwrap();
        let mut cur = std::io::Cursor::new(wire);
        let mut out = Vec::new();
        let hdr = rx.read_frame_into(&mut cur, &mut out, 256 * 1024).unwrap();
        assert_eq!(hdr.chunk_id, 42);
        assert_eq!(out, expected);
    }

    // [#16] Worker reserves memory at body-read entry, times out stalled body read with bounded wait, and releases shared mem_budget
    {
        let tok = "Pass12WorkerIoDeadlineTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(16 * 1024 * 1024);
        let mem_srv = mem_budget.clone();
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 2,
            max_mem_bytes: 16 * 1024 * 1024,
            max_frame_bytes: 64 * 1024 * 1024,
            allow_auth_only: false,
        };
        let caps = crate::resource::local_worker_caps(Some(2), Some(16 * 1024 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap(),
        );
        let (done_tx, done_rx) = std::sync::mpsc::channel::<anyhow::Result<()>>();
        let (reserved_tx, reserved_rx) = std::sync::mpsc::channel::<usize>();
        let srv = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            crate::worker::set_test_job_body_read_hook(Some(reserved_tx));
            let res = crate::worker::handle_connection_with_io_timeout(
                s,
                "test-peer",
                &cfg,
                &caps,
                pool,
                mem_srv,
                std::time::Duration::from_millis(300),
            );
            crate::worker::set_test_job_body_read_hook(None);
            let _ = done_tx.send(res);
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (_cipher, _) = client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 2, 16).unwrap();
        // Send a valid 32-byte JobReq header declaring 1 MiB payload, then intentionally stall without sending body!
        let hdr = FrameHeader {
            msg_type: MsgType::JobReq,
            codec: CodecId::Lz4 as u8,
            level: 1,
            flags: crate::protocol::FLAG_AEAD,
            chunk_id: 1,
            orig_len: 1024 * 1024,
            payload_len: 1024 * 1024,
            xxh3: 0,
        };
        cli.write_all(&hdr.encode()).unwrap();
        cli.flush().unwrap();
        // Deterministically observe the memory reserved right at body-read entry (no polling race).
        let t0 = std::time::Instant::now();
        let observed_reserved = reserved_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("Pass-21 #7: worker did not report body-read memory reservation");
        assert!(
            observed_reserved >= 1024 * 1024,
            "worker must reserve job memory before blocking on body read (observed {})",
            observed_reserved
        );
        // Bound the wait via channel so a broken deadline shuts down `cli` and fails promptly instead of hanging.
        let srv_res = match done_rx.recv_timeout(std::time::Duration::from_secs(3)) {
            Ok(r) => {
                srv.join().unwrap();
                r
            }
            Err(_) => {
                let _ = cli.shutdown(std::net::Shutdown::Both);
                drop(cli);
                let _ = srv.join();
                panic!("stalled worker body read did not time out within 3s");
            }
        };
        let err_msg = format!(
            "{:#}",
            srv_res.expect_err("stalled worker body read must return a timeout error")
        );
        assert!(
            err_msg.contains("worker job body read timed out")
                || err_msg.to_ascii_lowercase().contains("timed out"),
            "expected worker body-read timeout error, got: {}",
            err_msg
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(3),
            "stalled worker body read must time out promptly"
        );
        assert_eq!(
            mem_budget.used_bytes(),
            0,
            "timed-out worker connection must release all shared ByteBudget reservations"
        );
        drop(cli);
    }

    // [#18][#19][#21] NL recognizes `.`/`..` over bare CWD files, uses parse_size for RAM limits, and parses coordinated exclusion lists
    {
        let nl_dir = dir.join("nl_pass12");
        fs::create_dir_all(nl_dir.join("data")).unwrap();
        fs::write(nl_dir.join("fast"), b"decoy").unwrap();
        fs::write(nl_dir.join("report.bin"), b"data").unwrap();

        let p_dot =
            parse_natural_tokens_in_dir(&["fast backup of . locally".into()], &nl_dir).unwrap();
        assert_eq!(p_dot, vec!["pack", ".", "--preset", "fast", "--local"]);

        let p_bytes_ram = parse_natural_tokens_in_dir(
            &["compress ./report.bin using 1073741824B ram".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            p_bytes_ram,
            vec!["compress", "./report.bin", "--mem-limit", "1073741824B"]
        );

        assert!(
            parse_natural_tokens_in_dir(
                &["compress ./report.bin using 0.0001K ram".into()],
                &nl_dir
            )
            .is_err(),
            "sub-1-byte RAM limit must be rejected just like --mem-limit"
        );

        let p_prose_ram =
            parse_natural_tokens_in_dir(&["compress ./report.bin with big ram".into()], &nl_dir)
                .unwrap();
        assert_eq!(p_prose_ram, vec!["compress", "./report.bin"]);

        let p_excl_list = parse_natural_tokens_in_dir(
            &["pack ./data locally excluding cache and secrets".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            p_excl_list,
            vec![
                "pack",
                "./data",
                "--exclude",
                "cache",
                "--exclude",
                "secrets",
                "--local"
            ]
        );

        let p_excl_commas = parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, tmp, and secrets locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            p_excl_commas,
            vec![
                "pack",
                "./data",
                "--exclude",
                "cache",
                "--exclude",
                "tmp",
                "--exclude",
                "secrets",
                "--local"
            ]
        );
    }

    // [#22] Automatic RAM limit helper does not round 512 MiB host up to 1 GiB
    assert_eq!(crate::resource::auto_mem_limit_mb_for(512), 256);
    assert_eq!(crate::resource::auto_mem_limit_mb_for(1536), 512);
    assert_eq!(crate::resource::auto_mem_limit_mb_for(16384), 4096);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass13_audit_regressions() {
    use crate::pool::ByteBudget;
    use crate::protocol::WireCodec;
    use crate::resource::ProbedNode;
    use std::io::Write as _;

    let dir = temp_test_dir("pass13_regressions");

    // [#3] Retained seek index entries are charged against MAX_MANIFEST_AGGREGATE_MEM_BYTES before allocating manifest
    {
        let retained_seek_bytes =
            3_000_000usize * std::mem::size_of::<crate::container::ChunkIndexEntry>();
        let err = crate::container::check_manifest_memory_budget_with_retained(
            retained_seek_bytes,
            1024,
            192 * 1024 * 1024,
            0,
            0,
        )
        .unwrap_err();
        assert!(
            format!("{:#}", err).contains("aggregate memory"),
            "3M retained seek entries + 192 MiB manifest must exceed 256 MiB aggregate cap, got: {:#}",
            err
        );
        assert!(
            crate::container::check_manifest_memory_budget_with_retained(1024, 1024, 4096, 10, 512)
                .is_ok()
        );
    }

    // [#7] Unix MultiFileUnpacker retains pending dir sync + backup cleanup across commit() retries without re-publishing
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let sync_dir = dir.join("retry_sync_pending");
        fs::create_dir_all(&sync_dir).unwrap();
        let target = sync_dir.join("file.bin");
        fs::write(&target, b"OLD_DATA").unwrap();
        let ents = vec![crate::container::PackedFileEntry {
            rel_path: "file.bin".into(),
            stream_offset: 0,
            size: 8,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut u = crate::archiver::MultiFileUnpacker::prepare_with_fd_budget(
            &sync_dir, &ents, 8, true, 4,
        )
        .unwrap();
        u.write_slab(0, b"NEW_DATA").unwrap();
        // First commit publishes replacement, fails dir sync, retains backup, and returns Err
        let err1 = u.commit_with_test_hooks(None, true).unwrap_err();
        assert!(
            format!("{:#}", err1).contains("commit directory sync failed"),
            "expected dir sync failure, got: {:#}",
            err1
        );
        assert_eq!(fs::read(&target).unwrap(), b"NEW_DATA");
        let published_ino = fs::metadata(&target).unwrap().ino();
        let retained_backups: Vec<_> = fs::read_dir(&sync_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".cg_unpack_"))
            .collect();
        assert_eq!(
            retained_backups.len(),
            1,
            "backup must remain retained while dir sync is pending"
        );

        // Retry commit succeeds, resumes pending dir sync, cleans up retained backup, and does NOT re-publish target
        u.commit().unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().ino(),
            published_ino,
            "retry must not re-publish file"
        );
        assert_eq!(fs::read(&target).unwrap(), b"NEW_DATA");
        let remaining_backups: Vec<_> = fs::read_dir(&sync_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".cg_unpack_"))
            .collect();
        assert!(
            remaining_backups.is_empty(),
            "retry commit must unlink retained backup after dir sync"
        );
    }

    // [#8] Measured Zstd CCtx::sizeof() matches aligned zstd_encode_working_mem just below & at 1 MiB
    {
        for &len in &[1024 * 1024 - 1, 1024 * 1024] {
            let input = vec![0x42u8; len];
            let actual = crate::codec::measure_zstd_encode_cctx_sizeof(3, &input).unwrap();
            let estimated = crate::codec::codec_encode_working_mem(CodecId::Zstd, 3, len);
            assert!(
                estimated >= actual,
                "zstd_encode_working_mem(3, {}) = {} must cover actual CCtx::sizeof() = {}",
                len,
                estimated,
                actual
            );
            // Verify the aligned estimate is tight (within 2x of actual CCtx size, never distorted by mismatched LDM params)
            assert!(
                estimated <= actual.saturating_mul(2),
                "zstd_encode_working_mem(3, {}) = {} diverged excessively from actual CCtx::sizeof() = {}",
                len,
                estimated,
                actual
            );
        }
    }

    // [#9] run_pack rejects depth >= 257 before writing an archive that unpack would reject
    {
        let deep_root = dir.join("deep_pack_257");
        let mut cur = deep_root.clone();
        for i in 0..256 {
            cur.push(format!("d{}", i % 10));
        }
        if fs::create_dir_all(&cur).is_ok() {
            let deep_file = cur.join("leaf.txt");
            if fs::write(&deep_file, b"hello").is_ok() {
                let out_sqz = dir.join("deep_out.sqz");
                let probed = vec![ProbedNode {
                    spec: NodeSpec::local_default(),
                    caps: crate::resource::local_worker_caps(Some(1), Some(256 * 1024 * 1024)),
                    rtt_ms: 0.0,
                    probe_bw_mbps: 9999.0,
                    reachable: true,
                    error: None,
                }];
                let err = crate::scheduler::run_pack(crate::scheduler::PackParams {
                    source_dir: &deep_root,
                    output_path: &out_sqz,
                    allow_overwrite: true,
                    codec: CodecId::Zstd,
                    level: 1,
                    explicit_level: None,
                    preset: Preset::Fast,
                    auto_codec: false,
                    block_size: Some(64 * 1024),
                    mem_limit_bytes: 128 * 1024 * 1024,
                    security: SecurityMode::Aead,
                    schedule: ScheduleMode::LocalOnly,
                    wire_codec: WireCodec::Auto,
                    hedge: false,
                    dedup: false,
                    entropy_bypass: false,
                    excludes: &[],
                    token: "",
                    nodes: &probed,
                    quiet: true,
                })
                .unwrap_err();
                assert!(
                    format!("{:#}", err).contains("exceeds maximum directory depth"),
                    "expected depth limit rejection during pack, got: {:#}",
                    err
                );
                assert!(
                    !out_sqz.exists(),
                    "pack must reject depth-257 tree before writing output"
                );
            }
        }
    }

    // [#10] NodeSpec::parse normalizes `+7878` port to decimal `7878` in `target` and rejects port 0 / >65535
    {
        let spec = NodeSpec::parse("127.0.0.1:+7878").unwrap();
        assert_eq!(spec.target, "127.0.0.1:7878");
        assert!(NodeSpec::parse("127.0.0.1:0").is_err());
        assert!(NodeSpec::parse("127.0.0.1:70000").is_err());
        let v6 = NodeSpec::parse("[::1]:+7878").unwrap();
        assert_eq!(v6.target, "[::1]:7878");
    }

    // [#12] & [#13] NL quoted input `"ignore"` stays input (not exclusion cue), `excluding "ignore"` works,
    // and multi-arg shell tokens preserve `and` conjunctions while sentence-form `"and"` stays literal
    {
        let nl_dir = dir.join("nl_pass13");
        fs::create_dir_all(nl_dir.join("data")).unwrap();
        fs::write(nl_dir.join("ignore"), b"payload").unwrap();

        let p_quoted_in =
            parse_natural_tokens_in_dir(&["compress \"ignore\" into result.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(p_quoted_in, vec!["compress", "ignore", "-o", "result.sqz"]);

        let p_excl_quoted = parse_natural_tokens_in_dir(
            &["pack ./data excluding \"ignore\" locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            p_excl_quoted,
            vec!["pack", "./data", "--exclude", "ignore", "--local"]
        );

        let multi_args: Vec<String> = [
            "pack",
            "./data",
            "excluding",
            "cache",
            "and",
            "logs",
            "locally",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let p_multi = parse_natural_tokens_in_dir(&multi_args, &nl_dir).unwrap();
        assert_eq!(
            p_multi,
            vec![
                "pack",
                "./data",
                "--exclude",
                "cache",
                "--exclude",
                "logs",
                "--local"
            ]
        );

        let p_lit_and =
            parse_natural_tokens_in_dir(&["pack ./data excluding \"and\" locally".into()], &nl_dir)
                .unwrap();
        assert_eq!(
            p_lit_and,
            vec!["pack", "./data", "--exclude", "and", "--local"]
        );
    }

    // [#15] Temporary worker memory contention sends FLAG_RETRY_BUSY (keeping single remote worker eligible via backoff)
    {
        let tok = "Pass13RetryBusyContentionTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let busy_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let busy_srv = busy_count.clone();
        let caps = WorkerCaps {
            hostname: "busy-mock".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 2,
            max_threads: 2,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (mut cipher, _, _, _) = server_handshake(&mut s, tok, false, &caps).unwrap();
            let mut rx_buf = Vec::new();
            loop {
                let Ok((hdr_bytes, hdr)) = cipher.read_frame_header(&mut s) else {
                    break;
                };
                if hdr.msg_type == MsgType::Shutdown {
                    break;
                }
                if cipher
                    .read_frame_body_into(&mut s, &hdr_bytes, &hdr, &mut rx_buf, 16 * 1024 * 1024)
                    .is_err()
                {
                    break;
                }
                if hdr.msg_type == MsgType::JobReq {
                    let prev = busy_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if prev < 2 {
                        let mut msg = b"worker memory budget temporarily contended".to_vec();
                        let resp_hdr = FrameHeader {
                            msg_type: MsgType::Error,
                            codec: hdr.codec,
                            level: hdr.level,
                            flags: crate::protocol::FLAG_RETRY_BUSY,
                            chunk_id: hdr.chunk_id,
                            orig_len: 0,
                            payload_len: msg.len() as u32,
                            xxh3: 0,
                        };
                        let _ = cipher.write_frame(&mut s, resp_hdr, &mut msg);
                        continue;
                    }
                    let cid = CodecId::from_u8(hdr.codec).unwrap();
                    let mut out = compress_block(cid, hdr.level as i32, &rx_buf).unwrap();
                    let resp_hdr = FrameHeader {
                        msg_type: MsgType::JobResp,
                        codec: hdr.codec,
                        level: hdr.level,
                        flags: 0,
                        chunk_id: hdr.chunk_id,
                        orig_len: 100,
                        payload_len: out.len() as u32,
                        xxh3: xxhash_rust::xxh3::xxh3_64(&out),
                    };
                    let _ = cipher.write_frame(&mut s, resp_hdr, &mut out);
                }
            }
        });

        let src = dir.join("busy_src.bin");
        let dst = dir.join("busy_dst.sqz");
        let raw_payload = vec![0x61u8; 64 * 1024];
        fs::write(&src, &raw_payload).unwrap();
        let remote_only = vec![ProbedNode {
            spec: NodeSpec::parse(&format!("{}:threads=2,streams=1", addr)).unwrap(),
            caps: WorkerCaps {
                hostname: "busy-mock".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "TestCPU".into(),
                total_threads: 2,
                max_threads: 2,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 1.0,
            probe_bw_mbps: 1000.0,
            reachable: true,
            error: None,
        }];
        run_compress(CompressParams {
            input_path: &src,
            output_path: &dst,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: Preset::Fast,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &remote_only,
            quiet: true,
        })
        .unwrap();
        srv.join().unwrap();
        assert!(
            busy_count.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "single remote worker must remain eligible and retry after temporary FLAG_RETRY_BUSY"
        );
    }

    // [#17] Scheduled remote frame enforces ONE absolute deadline across slow-drip partial-progress response and recovers via retry
    {
        let prev_ms = crate::scheduler::set_scheduler_frame_io_timeout_ms_for_test(Some(250));
        struct RestoreTimeout(Option<u64>);
        impl Drop for RestoreTimeout {
            fn drop(&mut self) {
                crate::scheduler::set_scheduler_frame_io_timeout_ms_for_test(self.0);
            }
        }
        let _restore = RestoreTimeout(prev_ms);

        let tok = "Pass13SlowDripDeadlineTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let caps = WorkerCaps {
            hostname: "drip-mock".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 1,
            max_threads: 1,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let drip_finished_normally = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_drip = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drip_bytes_sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_arrived_while_sending =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reconnect_before_watchdog =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let drip_finished_s = drip_finished_normally.clone();
        let stop_drip_s = stop_drip.clone();
        let drip_bytes_s = drip_bytes_sent.clone();
        let retry_while_s = retry_arrived_while_sending.clone();
        let reconnect_wd_s = reconnect_before_watchdog.clone();
        let srv = thread::spawn(move || {
            // Connection 1: accept JobReq, then drip 1 byte every 40ms across ~3.8s on a background thread
            // so a mere 250ms inactivity timeout would never fire while bytes keep arriving.
            // An independent 3s watchdog guarantees the test can never hang if deadline enforcement regresses.
            let (mut s1, _) = listener.accept().unwrap();
            let (mut c1, _, _, _) = server_handshake(&mut s1, tok, false, &caps).unwrap();
            let mut rx_buf = Vec::new();
            let (hb, h) = c1.read_frame_header(&mut s1).unwrap();
            c1.read_frame_body_into(&mut s1, &hb, &h, &mut rx_buf, 16 * 1024 * 1024)
                .unwrap();
            let fake_hdr = FrameHeader {
                msg_type: MsgType::JobResp,
                codec: h.codec,
                level: h.level,
                flags: crate::protocol::FLAG_AEAD,
                chunk_id: h.chunk_id,
                orig_len: 100,
                payload_len: 1024,
                xxh3: 0,
            }
            .encode();
            let mut drip_payload = fake_hdr.to_vec();
            drip_payload.extend_from_slice(&[0xABu8; 64]);
            let hdr_len = fake_hdr.len();

            let watchdog_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let drip_finished_t = drip_finished_s.clone();
            let stop_drip_t = stop_drip_s.clone();
            let drip_bytes_t = drip_bytes_s.clone();
            let drip_thread = thread::spawn(move || {
                let mut completed_all = true;
                for &b in &drip_payload {
                    if stop_drip_t.load(std::sync::atomic::Ordering::SeqCst)
                        || std::time::Instant::now() >= watchdog_deadline
                    {
                        completed_all = false;
                        break;
                    }
                    if s1.write_all(&[b]).is_err() {
                        completed_all = false;
                        break;
                    }
                    let _ = s1.flush();
                    drip_bytes_t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
                if completed_all {
                    drip_finished_t.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                // Keep socket handle alive until retry signals stop OR independent watchdog fires.
                while !stop_drip_t.load(std::sync::atomic::Ordering::SeqCst)
                    && std::time::Instant::now() < watchdog_deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                let _ = s1.shutdown(std::net::Shutdown::Both);
                drop(s1);
            });

            // Connection 2 (roam/stall reconnect): MUST arrive before watchdog fires and before Connection 1 finishes dripping!
            let _ = listener.set_nonblocking(true);
            let mut s2_opt = None;
            while std::time::Instant::now() < watchdog_deadline {
                match listener.accept() {
                    Ok((s, _)) => {
                        let _ = s.set_nonblocking(false);
                        s2_opt = Some(s);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            let Some(mut s2) = s2_opt else {
                stop_drip_s.store(true, std::sync::atomic::Ordering::SeqCst);
                drip_thread.join().unwrap();
                return;
            };
            reconnect_wd_s.store(true, std::sync::atomic::Ordering::SeqCst);
            let sent_so_far = drip_bytes_s.load(std::sync::atomic::Ordering::SeqCst);
            let completed_normally = drip_finished_s.load(std::sync::atomic::Ordering::SeqCst);
            if !completed_normally && sent_so_far > 0 && sent_so_far < hdr_len {
                retry_while_s.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            stop_drip_s.store(true, std::sync::atomic::Ordering::SeqCst);

            let (mut c2, _, _, _) = server_handshake(&mut s2, tok, false, &caps).unwrap();
            let mut rx2 = Vec::new();
            loop {
                let Ok((hb2, h2)) = c2.read_frame_header(&mut s2) else {
                    break;
                };
                if h2.msg_type == MsgType::Shutdown {
                    break;
                }
                if c2
                    .read_frame_body_into(&mut s2, &hb2, &h2, &mut rx2, 16 * 1024 * 1024)
                    .is_err()
                {
                    break;
                }
                if h2.msg_type == MsgType::JobReq {
                    let cid = CodecId::from_u8(h2.codec).unwrap();
                    let mut out = compress_block(cid, h2.level as i32, &rx2).unwrap();
                    let resp_hdr = FrameHeader {
                        msg_type: MsgType::JobResp,
                        codec: h2.codec,
                        level: h2.level,
                        flags: 0,
                        chunk_id: h2.chunk_id,
                        orig_len: 50,
                        payload_len: out.len() as u32,
                        xxh3: xxhash_rust::xxh3::xxh3_64(&out),
                    };
                    let _ = c2.write_frame(&mut s2, resp_hdr, &mut out);
                }
            }
            drip_thread.join().unwrap();
        });

        let src = dir.join("drip_src.bin");
        let dst = dir.join("drip_dst.sqz");
        fs::write(&src, vec![0x55u8; 32 * 1024]).unwrap();
        let remote_only = vec![ProbedNode {
            spec: NodeSpec::parse(&format!("{}:threads=1,streams=1", addr)).unwrap(),
            caps: WorkerCaps {
                hostname: "drip-mock".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "TestCPU".into(),
                total_threads: 1,
                max_threads: 1,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 1.0,
            probe_bw_mbps: 1000.0,
            reachable: true,
            error: None,
        }];
        let t0 = std::time::Instant::now();
        run_compress(CompressParams {
            input_path: &src,
            output_path: &dst,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: Preset::Fast,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &remote_only,
            quiet: true,
        })
        .unwrap();
        srv.join().unwrap();
        assert!(
            reconnect_before_watchdog.load(std::sync::atomic::Ordering::SeqCst),
            "reconnect MUST arrive before the independent 3s connection-1 watchdog fires"
        );
        assert!(
            retry_arrived_while_sending.load(std::sync::atomic::Ordering::SeqCst),
            "retry connection MUST arrive before connection 1 closes while bytes are still dripping (sent={} bytes)",
            drip_bytes_sent.load(std::sync::atomic::Ordering::SeqCst)
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(4),
            "slow-drip remote frame must time out on absolute deadline and recover quickly (took {:?})",
            t0.elapsed()
        );
    }

    // [#18] Worker applies frame_io_timeout to partial header completion while letting idle connections stay open
    {
        let tok = "Pass13PartialHdrTimeoutTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(16 * 1024 * 1024);
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 1,
            max_mem_bytes: 16 * 1024 * 1024,
            max_frame_bytes: 64 * 1024 * 1024,
            allow_auth_only: false,
        };
        let caps = crate::resource::local_worker_caps(Some(1), Some(16 * 1024 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let (done_tx, done_rx) = std::sync::mpsc::channel::<anyhow::Result<()>>();
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let r = crate::worker::handle_connection_with_io_timeout(
                s,
                "partial-hdr-peer",
                &cfg,
                &caps,
                pool,
                mem_budget,
                std::time::Duration::from_millis(200),
            );
            let _ = done_tx.send(r);
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (_cipher, _) = client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 16).unwrap();
        // Stay completely idle longer than frame_io_timeout (300ms > 200ms): idle authenticated connection MUST stay open!
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            done_rx.try_recv().is_err(),
            "idle authenticated worker connection must remain open past frame_io_timeout"
        );
        // Now send only 10 bytes of a 32-byte header and stall: worker MUST time out promptly!
        cli.write_all(&crate::protocol::FRAME_MAGIC).unwrap();
        cli.write_all(&[0u8; 6]).unwrap();
        cli.flush().unwrap();
        let srv_res = match done_rx.recv_timeout(std::time::Duration::from_secs(3)) {
            Ok(r) => {
                srv.join().unwrap();
                r
            }
            Err(_) => {
                let _ = cli.shutdown(std::net::Shutdown::Both);
                drop(cli);
                let _ = srv.join();
                panic!("worker stalled indefinitely on partial header");
            }
        };
        let err_msg = format!(
            "{:#}",
            srv_res.expect_err("partial header stall must time out")
        );
        assert!(
            err_msg.contains("worker frame header read timed out")
                || err_msg.to_ascii_lowercase().contains("timed out"),
            "expected header read timeout, got: {}",
            err_msg
        );
        drop(cli);
    }

    // [#19] StagedSingleFile::publish rejects overwrite if destination mode/identity changes during sync_all,
    // while cleanly replacing a stable destination with its restrictions intact
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dst_race = dir.join("staged_race.bin");
        fs::write(&dst_race, b"ORIGINAL_SECRET").unwrap();
        fs::set_permissions(&dst_race, fs::Permissions::from_mode(0o644)).unwrap();

        let mut staged =
            crate::scheduler::StagedSingleFile::create_for_test(&dst_race, true).unwrap();
        staged.write_bytes_for_test(b"NEW_DATA").unwrap();
        let err = staged
            .publish_with_after_sync_hook(Some(&|p: &Path| {
                // Tighten destination mode from 0644 -> 0600 during sync_all!
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
            }))
            .unwrap_err();
        assert!(
            format!("{:#}", err).contains("access restrictions changed"),
            "expected fail-closed restriction-change error, got: {:#}",
            err
        );
        assert_eq!(
            fs::read(&dst_race).unwrap(),
            b"ORIGINAL_SECRET",
            "original tightened destination must be preserved on rollback"
        );
        assert_eq!(
            fs::metadata(&dst_race).unwrap().permissions().mode() & 0o777,
            0o600,
            "destination's tightened 0600 mode must remain intact"
        );

        // Stable destination (unchanged during sync) replaces cleanly with its 0600 restriction preserved!
        let mut staged_ok =
            crate::scheduler::StagedSingleFile::create_for_test(&dst_race, true).unwrap();
        staged_ok.write_bytes_for_test(b"UPDATED_SECRET").unwrap();
        staged_ok.publish().unwrap();
        assert_eq!(fs::read(&dst_race).unwrap(), b"UPDATED_SECRET");
        assert_eq!(
            fs::metadata(&dst_race).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass14_audit_regressions() {
    use crate::pool::ByteBudget;
    use crate::protocol::WireCodec;
    use std::io::{Read, Seek, Write};
    let dir = temp_test_dir("pass14_regs");

    // (#1) Legacy 32 MiB Bzip3 blocks decode cleanly & reserve full SAIS workspace while >32 MiB is rejected
    {
        let payload: Vec<u8> = b"CrushGrid legacy 32 MiB Bzip3 block compatibility line!\n"
            .iter()
            .copied()
            .cycle()
            .take(8192)
            .collect();
        let legacy_blk_bytes = 32 * 1024 * 1024usize;
        let mut legacy_bz3 = Vec::new();
        {
            let mut enc = bzip3::read::Bz3Encoder::new(
                payload.as_slice(),
                bzip3::BlockSize::mib(32).unwrap(),
            )
            .unwrap();
            enc.read_to_end(&mut legacy_bz3).unwrap();
        }
        // Decoder working-memory reservation must account for full 32 MiB SAIS + swap workspace (> 128 MiB)
        let reserved = crate::codec::codec_decode_working_mem(CodecId::Bzip3, &legacy_bz3);
        let expected_wm = crate::codec::bzip3_working_mem_bytes(legacy_blk_bytes);
        assert_eq!(reserved, expected_wm);
        assert!(reserved > crate::codec::MAX_BZIP3_WORKING_MEM_BYTES);

        // Full .sqz archive round-trip with legacy 32 MiB Bzip3 slab
        let sqz_path = dir.join("legacy_32m.sqz");
        let out_path = dir.join("legacy_32m.out");
        {
            use crate::container::{
                CHUNK_FLAG_COMPRESSED, ChunkIndexEntry, SQZ_HEADER_LEN, finalize_sqz,
                write_sqz_header_placeholder,
            };
            let mut f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&sqz_path)
                .unwrap();
            write_sqz_header_placeholder(&mut f).unwrap();
            f.write_all(&legacy_bz3).unwrap();
            let entry = ChunkIndexEntry {
                chunk_id: 0,
                comp_offset: SQZ_HEADER_LEN as u64,
                comp_len: legacy_bz3.len() as u32,
                orig_offset: 0,
                orig_len: payload.len() as u32,
                xxh3_64: xxhash_rust::xxh3::xxh3_64(&payload),
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                slab_codec: CodecId::Bzip3,
            };
            let whole_hash = *blake3::hash(&payload).as_bytes();
            finalize_sqz(
                &mut f,
                CodecId::Bzip3,
                16,
                legacy_blk_bytes as u32,
                payload.len() as u64,
                whole_hash,
                &[entry],
                &[],
            )
            .unwrap();
        }
        let local_nodes = probe_nodes(&[NodeSpec::local_default()], "", SecurityMode::Aead);
        run_decompress(DecompressParams {
            input_path: &sqz_path,
            output_path: &out_path,
            allow_overwrite: true,
            mem_limit_bytes: 512 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: WireCodec::None,
            hedge: false,
            verify: true,
            token: "Pass14LegacyBz3Tok!",
            nodes: &local_nodes,
            quiet: true,
        })
        .unwrap();
        assert_eq!(fs::read(&out_path).unwrap(), payload);

        // Oversized 33 MiB Bzip3 header must still be rejected
        let mut bogus = legacy_bz3.clone();
        bogus[5..9].copy_from_slice(&((33 * 1024 * 1024i32).to_le_bytes()));
        assert!(decompress_block(CodecId::Bzip3, &bogus, payload.len()).is_err());
    }

    // (#2) Writer charges retained seek-entry memory against manifest budget BEFORE writing metadata
    {
        use crate::container::{
            CHUNK_FLAG_RAW_STORED, ChunkIndexEntry, PackedFileEntry, SQZ_ENTRY_LEN, SQZ_HEADER_LEN,
            finalize_sqz_with_caps, read_manifest, write_sqz_header_placeholder,
        };
        let entry_mem = std::mem::size_of::<ChunkIndexEntry>();
        let seek_cap = 200 * (SQZ_ENTRY_LEN + entry_mem);
        let entries_fail: Vec<ChunkIndexEntry> = (0..120u64)
            .map(|i| ChunkIndexEntry {
                chunk_id: i,
                comp_offset: SQZ_HEADER_LEN as u64 + i,
                comp_len: 1,
                orig_offset: i,
                orig_len: 1,
                xxh3_64: 0,
                chunk_flags: CHUNK_FLAG_RAW_STORED,
                slab_codec: CodecId::Raw,
            })
            .collect();
        let files_many: Vec<PackedFileEntry> = (0..30u64)
            .map(|i| PackedFileEntry {
                rel_path: format!("dir_{:02}/sub_{:02}/file_{:04}.txt", i % 5, i % 7, i),
                stream_offset: i,
                size: 1,
                mtime_secs: 0,
                is_dir: false,
            })
            .collect();
        let raw_manifest_est: usize = 8 + files_many
            .iter()
            .map(|f| 29 + f.rel_path.len())
            .sum::<usize>();
        let zstd_wm = crate::codec::zstd_encode_working_mem(6, raw_manifest_est);
        let manifest_cap = zstd_wm + 160 * entry_mem;
        // Verify Zstd encoder working memory is itself charged against the manifest budget!
        assert!(
            crate::container::encode_file_manifest_with_retained_cap(
                &files_many,
                0,
                zstd_wm.saturating_sub(1)
            )
            .is_err(),
            "manifest encoder must charge level-6 Zstd working memory against manifest cap"
        );
        // Verify each section fits separately, yet combined fails BEFORE writing any manifest bytes!
        assert!(
            crate::container::encode_file_manifest_with_retained_cap(&files_many, 0, manifest_cap)
                .is_ok()
        );
        let fail_path = dir.join("combined_budget_fail.sqz");
        let mut f_fail = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&fail_path)
            .unwrap();
        write_sqz_header_placeholder(&mut f_fail).unwrap();
        f_fail.write_all(&vec![b'x'; entries_fail.len()]).unwrap();
        let pos_before = f_fail.stream_position().unwrap();
        let err = finalize_sqz_with_caps(
            &mut f_fail,
            CodecId::Raw,
            0,
            64 * 1024,
            entries_fail.len() as u64,
            [0u8; 32],
            &entries_fail,
            &files_many,
            seek_cap,
            manifest_cap,
        )
        .unwrap_err();
        assert!(
            format!("{:#}", err).contains("retained index bytes"),
            "expected combined retained-index manifest budget error, got: {:#}",
            err
        );
        assert_eq!(
            f_fail.stream_position().unwrap(),
            pos_before,
            "writer must reject combined budget BEFORE writing manifest bytes"
        );

        // Nearby case with fewer seek entries fits combined budget and round-trips cleanly!
        let entries_ok = &entries_fail[..30];
        let ok_path = dir.join("combined_budget_ok.sqz");
        let mut f_ok = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&ok_path)
            .unwrap();
        write_sqz_header_placeholder(&mut f_ok).unwrap();
        f_ok.write_all(&vec![b'x'; entries_ok.len()]).unwrap();
        finalize_sqz_with_caps(
            &mut f_ok,
            CodecId::Raw,
            0,
            64 * 1024,
            entries_ok.len() as u64,
            [0u8; 32],
            entries_ok,
            &files_many,
            seek_cap,
            manifest_cap,
        )
        .unwrap();
        let parsed = read_manifest(&mut f_ok).unwrap();
        assert_eq!(parsed.entries.len(), entries_ok.len());
        assert_eq!(parsed.files.len(), files_many.len());
    }

    // (#14, #20, #24) Natural-language parser fixes
    {
        let parse14 = |s: &str| parse_natural_tokens_in_dir(&[s.to_string()], &dir).unwrap();
        // #14: Quoted "to" after `output` is destination, not connector; unquoted `output to` still works
        let r14a = parse14(r#"pack ./data output "to""#);
        assert!(
            r14a.windows(2).any(|w| w[0] == "-o" && w[1] == "to"),
            "quoted \"to\" after output must be destination (got {:?})",
            r14a
        );
        let r14b = parse14("pack ./data output to ./backup.sqz");
        assert!(
            r14b.windows(2)
                .any(|w| w[0] == "-o" && w[1] == "./backup.sqz"),
            "unquoted `output to` must remain a connector (got {:?})",
            r14b
        );

        // #20: Quoted extraction destination before trailing prose emits `-o`; unquoted purpose clause stays rejected
        let r20a = parse14(r#"extract backup.sqz to "restored files" and verify"#);
        assert!(
            r20a.windows(2)
                .any(|w| w[0] == "-o" && w[1] == "restored files"),
            "quoted extraction target before trailing prose must emit -o (got {:?})",
            r20a
        );
        let r20b = parse14("extract backup.sqz to save space");
        assert!(
            !r20b.iter().any(|a| a == "-o"),
            "unquoted purpose clause 'to save space' must NOT emit -o (got {:?})",
            r20b
        );

        // #24: Unquoted separator comma after quoted exclude name splits list while literal comma inside quotes stays intact
        let r24a = parse14(r#"pack ./data excluding "cache", logs"#);
        assert!(
            r24a.windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "cache")
                && r24a
                    .windows(2)
                    .any(|w| w[0] == "--exclude" && w[1] == "logs"),
            "unquoted comma after quoted exclude must exclude both names (got {:?})",
            r24a
        );
        let r24b = parse14(r#"pack ./data excluding "cache," logs"#);
        assert!(
            r24b.windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "cache,")
                && !r24b
                    .windows(2)
                    .any(|w| w[0] == "--exclude" && w[1] == "logs"),
            "literal comma inside quotes must stay part of exclude name (got {:?})",
            r24b
        );
    }

    // (#17) wire_shrink_max_bytes accounts for Zstd encoder workspace above raw output bound
    {
        let out_only = zstd_safe::compress_bound(256 * 1024);
        let with_ws = crate::codec::wire_shrink_max_bytes(true, false, 256 * 1024);
        assert!(
            with_ws > out_only,
            "Zstd response shrink budget ({}) must exceed output-only bound ({}) by encoder workspace",
            with_ws,
            out_only
        );
        assert_eq!(
            with_ws,
            out_only + crate::codec::wire_shrink_zstd1_working_mem(256 * 1024)
        );
    }

    // (#18) Token minimum length applies to trimmed Unicode characters, not padded/UTF-8 bytes
    {
        assert!(crate::resource::validate_token_security("  abcd  ").is_err());
        assert!(crate::resource::validate_token_security("🔑🔑🔑").is_err());
        assert!(crate::resource::validate_token_security("  a1b2c3d4  ").is_ok());
        assert!(crate::resource::validate_token_security("αβγδεζηθ").is_ok());
    }

    // (#19) Worker connection handler returns TX response-write timeout error when RX exits via EOF/reset
    {
        let tok = "Pass14WorkerTxTimeoutTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(32 * 1024 * 1024);
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 1,
            max_mem_bytes: 32 * 1024 * 1024,
            max_frame_bytes: 64 * 1024 * 1024,
            allow_auth_only: true,
        };
        let caps = crate::resource::local_worker_caps(Some(1), Some(32 * 1024 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (rx_eof_tx, rx_eof_rx) = std::sync::mpsc::channel();
        let server_events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let server_events_srv = server_events.clone();
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let _ = socket2::SockRef::from(&s).set_send_buffer_size(64 * 1024);
            struct ResetRxEofHook;
            impl Drop for ResetRxEofHook {
                fn drop(&mut self) {
                    crate::worker::set_test_rx_eof_break_hook(None);
                    crate::worker::set_test_server_event_log(None);
                }
            }
            crate::worker::set_test_rx_eof_break_hook(Some(rx_eof_tx));
            crate::worker::set_test_server_event_log(Some(server_events_srv));
            let _reset_hook = ResetRxEofHook;
            let res = crate::worker::handle_connection_with_io_timeout(
                s,
                "tx-timeout-peer",
                &cfg,
                &caps,
                pool,
                mem_budget,
                std::time::Duration::from_millis(800),
            );
            let _ = done_tx.send(());
            res
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let _ = socket2::SockRef::from(&cli).set_recv_buffer_size(64 * 1024);
        let (mut cipher, _) =
            client_handshake(&mut cli, tok, SecurityMode::AuthOnly, 0, 1, 32).unwrap();
        // Pre-frame 8 x 2 MiB (16 MiB total) AuthOnly probes so RX drains all 8 frames (<= resp_tx
        // capacity 10) + client EOF in milliseconds across Linux/macOS/Windows debug builds, while
        // the 16 MiB reply burst exceeds even macOS's 4 MiB loopback send buffer and forces TX timeout.
        let mut wire_frames = Vec::with_capacity(8 * (2 * 1024 * 1024 + 64));
        let probe_bytes = vec![0x42u8; 2 * 1024 * 1024];
        for i in 0..8u64 {
            let mut body = probe_bytes.clone();
            let hdr = FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: i,
                orig_len: body.len() as u32,
                payload_len: body.len() as u32,
                xxh3: xxhash_rust::xxh3::xxh3_64(&body),
            };
            cipher
                .write_frame(&mut wire_frames, hdr, &mut body)
                .expect("pre-framing probe frame must succeed");
        }
        {
            let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut d_cli = crate::protocol::DeadlineTcp::new(
                &mut cli,
                write_deadline,
                "tx-timeout test client write timed out",
            );
            d_cli
                .write_all(&wire_frames)
                .expect("client burst write before Shutdown::Write must succeed");
        }
        cli.shutdown(std::net::Shutdown::Write)
            .expect("client Shutdown::Write before server TX timeout must succeed");
        let rx_eof_kind = rx_eof_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("server RX loop must reach client EOF/reset branch before TX timeout");
        assert!(
            matches!(
                rx_eof_kind,
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
            "expected UnexpectedEof or ConnectionReset from client half-close, got {:?}",
            rx_eof_kind
        );
        match done_rx.recv_timeout(std::time::Duration::from_secs(8)) {
            Ok(()) => {
                let srv_res = srv.join().unwrap();
                let err = srv_res.expect_err(
                    "worker must return TX write timeout error to supervisor instead of Ok(())",
                );
                let chain = format!("{:#}", err);
                assert!(
                    chain.contains("worker response write timed out"),
                    "expected specific response-write timeout in worker error chain, got: {}",
                    chain
                );
                let recorded_order = server_events.lock().unwrap().clone();
                assert_eq!(
                    recorded_order,
                    vec!["rx_eof", "tx_timeout"],
                    "server must observe client RX EOF before reporting TX write timeout"
                );
            }
            Err(_) => {
                let _ = cli.shutdown(std::net::Shutdown::Both);
                let _ = srv.join();
                panic!(
                    "worker TX timeout test timed out waiting for server exit (kernel may have buffered all echoes)"
                );
            }
        }
        drop(cli);
    }

    // (#21) Non-UTF-8 Unix path renders byte-preserving Bash ANSI-C string instead of lossy replacement char
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw_path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/cg\xffdir/cluster.conf"));
        let rendered = crate::resource::format_shell_path(raw_path, false);
        assert_eq!(rendered, "$'/tmp/cg\\xffdir/cluster.conf'");
        assert!(!rendered.contains('\u{FFFD}'));
    }

    // (#23) DeadlineBufReader rejects already-buffered bytes after deadline expiration (with nonexpired control)
    {
        use std::io::BufRead;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        client.write_all(b"HEADER").unwrap();
        client.flush().unwrap();
        let mut br = std::io::BufReader::with_capacity(1024, server);
        // Control: nonexpired DeadlineBufReader reads exact header regardless of TCP segmentation.
        let future_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        {
            let mut dbr_ok =
                crate::protocol::DeadlineBufReader::new(&mut br, future_deadline, "control read");
            let mut hdr = [0u8; 6];
            dbr_ok.read_exact(&mut hdr).unwrap();
            assert_eq!(&hdr, b"HEADER");
        }
        // Now send trailing bytes and populate BufReader directly (works for any >=1 TCP segment size).
        client.write_all(b"TAIL_BYTES").unwrap();
        client.flush().unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let buffered_len = br.fill_buf().unwrap().len();
        assert!(
            buffered_len >= 1,
            "fill_buf must populate buffered trailing bytes, got {}",
            buffered_len
        );
        let before_expired = br.buffer().len();
        let past_deadline = std::time::Instant::now() - std::time::Duration::from_millis(5);
        {
            let mut dbr = crate::protocol::DeadlineBufReader::new(
                &mut br,
                past_deadline,
                "expired buffered read",
            );
            let mut rest = [0u8; 4];
            let err = dbr.read(&mut rest).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(err.to_string().contains("expired buffered read"));
        }
        assert_eq!(
            br.buffer().len(),
            before_expired,
            "expired DeadlineBufReader must not consume buffered bytes"
        );
    }

    // (#10 & #12) Unix staging enforces 0600 even under restrictive umask (verified before commit in isolated child),
    // and post-publish sync report names outputs + backups
    #[cfg(unix)]
    {
        let child_stage_dir = dir.join("umask_child_stage");
        let child_out = std::process::Command::new(std::env::current_exe().unwrap())
            .env("CRUSHGRID_CHILD_UMASK_STAGE_CHECK", &child_stage_dir)
            .arg("--exact")
            .arg("tests::test_unix_staging_mode_0600_under_restrictive_umask_child_helper")
            .arg("--nocapture")
            .output()
            .expect("must spawn isolated umask child check");
        assert!(
            child_out.status.success(),
            "isolated umask 0477 staging-mode check failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&child_out.stdout),
            String::from_utf8_lossy(&child_out.stderr)
        );

        let root_sync = dir.join("sync_report_out");
        fs::create_dir_all(&root_sync).unwrap();
        fs::write(root_sync.join("keep.txt"), b"OLD").unwrap();
        let manifest = vec![crate::container::PackedFileEntry {
            rel_path: "keep.txt".into(),
            stream_offset: 0,
            size: 3,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut unpacker =
            crate::archiver::MultiFileUnpacker::prepare(&root_sync, &manifest, 3, true).unwrap();
        unpacker.write_slab(0, b"NEW").unwrap();
        let err = unpacker.commit_with_test_hooks(None, true).unwrap_err();
        assert!(format!("{:#}", err).contains("commit directory sync failed"));
        assert!(unpacker.has_pending_post_publish_work());
        let report = unpacker.pending_post_publish_report().unwrap();
        assert!(
            report.contains("keep.txt")
                && report.contains("already published")
                && report.contains("retained backup")
        );
        // Subsequent retry completes cleanly and clears pending work!
        unpacker.commit().unwrap();
        assert!(!unpacker.has_pending_post_publish_work());
        assert_eq!(fs::read(root_sync.join("keep.txt")).unwrap(), b"NEW");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass15_audit_regressions() {
    use crate::pool::ByteBudget;
    use std::io::Write;
    use std::net::TcpListener;
    use std::path::PathBuf;

    let dir = temp_test_dir("pass15_audit");

    // (#1 & #8) Zstd Seekable stored Frame_Size mismatch rejected + SQZ seek table inside header rejected before read
    {
        let zst_path = dir.join("bad_framesize.zst");
        let comp = crate::codec::compress_block(CodecId::Zstd, 1, b"hello seekable!!").unwrap();
        let mut zf = fs::File::create(&zst_path).unwrap();
        zf.write_all(&comp).unwrap();
        let entry = crate::container::ChunkIndexEntry {
            chunk_id: 0,
            comp_offset: 0,
            comp_len: comp.len() as u32,
            orig_offset: 0,
            orig_len: 16,
            xxh3_64: 0,
            chunk_flags: 0,
            slab_codec: CodecId::Zstd,
        };
        crate::container::write_zstd_seekable_footer(&mut zf, &[entry]).unwrap();
        zf.flush().unwrap();
        drop(zf);
        // Verify valid archive reads cleanly first
        let mut zr = fs::File::open(&zst_path).unwrap();
        assert_eq!(
            crate::container::read_manifest(&mut zr)
                .unwrap()
                .entries
                .len(),
            1
        );
        drop(zr);
        // Tamper stored skippable Frame_Size (footer = 8B skippable header + 8B entry + 9B descriptor = 25B)
        let mut bytes = fs::read(&zst_path).unwrap();
        let len = bytes.len();
        let size_off = len - 25 + 4;
        let orig_sz = u32::from_le_bytes(bytes[size_off..size_off + 4].try_into().unwrap());
        bytes[size_off..size_off + 4].copy_from_slice(&(orig_sz + 4).to_le_bytes());
        fs::write(&zst_path, &bytes).unwrap();
        let mut zbad = fs::File::open(&zst_path).unwrap();
        let err = crate::container::read_manifest(&mut zbad).unwrap_err();
        assert!(
            format!("{:#}", err).contains("skippable frame size"),
            "mismatched Zstd Seekable Frame_Size must fail: {:#}",
            err
        );

        // SQZ table offset inside header (< SQZ_HEADER_LEN = 80) rejected before seek/alloc
        let sqz_path = dir.join("inside_hdr.sqz");
        let c2 = crate::codec::compress_block(CodecId::Lz4, 1, b"0123456789abcdef").unwrap();
        let mut sf = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&sqz_path)
            .unwrap();
        crate::container::write_sqz_header_placeholder(&mut sf).unwrap();
        let c_off = 80u64;
        sf.write_all(&c2).unwrap();
        let sent = crate::container::ChunkIndexEntry {
            chunk_id: 0,
            comp_offset: c_off,
            comp_len: c2.len() as u32,
            orig_offset: 0,
            orig_len: 16,
            xxh3_64: xxhash_rust::xxh3::xxh3_64(b"0123456789abcdef"),
            chunk_flags: 0,
            slab_codec: CodecId::Lz4,
        };
        crate::container::finalize_sqz(&mut sf, CodecId::Lz4, 1, 4096, 16, [0u8; 32], &[sent], &[])
            .unwrap();
        drop(sf);
        let mut sbytes = fs::read(&sqz_path).unwrap();
        let slen = sbytes.len();
        // SQZ 24-byte trailer: [table_offset: u64][num_entries: u64][magic: 8B]; set table_offset = 16 (< 80)
        sbytes[slen - 24..slen - 16].copy_from_slice(&16u64.to_le_bytes());
        fs::write(&sqz_path, &sbytes).unwrap();
        let mut sbad = fs::File::open(&sqz_path).unwrap();
        let serr = crate::container::read_manifest(&mut sbad).unwrap_err();
        assert!(
            format!("{:#}", serr).contains("table_offset"),
            "SQZ seek table inside header must be rejected: {:#}",
            serr
        );
    }

    // (#3) Empty file inside another file's span offset is accepted; overlapping nonempty files are rejected
    {
        let empty_ok = vec![
            crate::container::PackedFileEntry {
                rel_path: "data.bin".into(),
                stream_offset: 0,
                size: 8,
                mtime_secs: 0,
                is_dir: false,
            },
            crate::container::PackedFileEntry {
                rel_path: "empty.txt".into(),
                stream_offset: 4,
                size: 0,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        crate::archiver::validate_manifest_preflight(&empty_ok, 8)
            .expect("empty file at interior offset must not trigger overlap failure");

        let overlap_bad = vec![
            crate::container::PackedFileEntry {
                rel_path: "a.bin".into(),
                stream_offset: 0,
                size: 8,
                mtime_secs: 0,
                is_dir: false,
            },
            crate::container::PackedFileEntry {
                rel_path: "b.bin".into(),
                stream_offset: 4,
                size: 2,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        let oerr = crate::archiver::validate_manifest_preflight(&overlap_bad, 10).unwrap_err();
        assert!(format!("{:#}", oerr).contains("overlapping"));
    }

    // (#14) Non-UTF-8 Unix filenames rejected cleanly during pack scan (never silently lossy-merged)
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bad_dir = dir.join("nonutf8_pack");
        fs::create_dir_all(&bad_dir).unwrap();
        let bad_name = std::ffi::OsStr::from_bytes(b"bad_\xff_name.txt");
        if fs::write(bad_dir.join(bad_name), b"payload").is_ok() {
            let err = match crate::archiver::build_pack_plan(&bad_dir, &[], &[]) {
                Ok(_) => panic!("non-UTF-8 filename must be rejected"),
                Err(e) => e,
            };
            assert!(
                format!("{:#}", err).contains("non-UTF-8"),
                "non-UTF-8 filename must be rejected: {:#}",
                err
            );
        }
    }

    // (#6) Trailing separator on single-file output rejected, while plain file path succeeds
    {
        let out_file = dir.join("single_out.sqz");
        let inp_file = dir.join("single_in.bin");
        fs::write(&inp_file, b"single file payload").unwrap();
        let trailing = PathBuf::from(format!("{}/", out_file.display()));
        let local_caps = crate::resource::local_worker_caps(Some(1), Some(64 * 1024 * 1024));
        let nodes = vec![crate::resource::ProbedNode {
            spec: crate::resource::NodeSpec {
                target: "local".into(),
                is_local: true,
                threads: crate::resource::ThreadAlloc::Exact(1),
                mem_bytes: Some(64 * 1024 * 1024),
                bw_limit_bps: None,
                streams: 1,
                streams_explicit: false,
                enabled: true,
            },
            caps: local_caps,
            rtt_ms: 0.0,
            probe_bw_mbps: 10_000.0,
            reachable: true,
            error: None,
        }];
        let err = crate::scheduler::run_compress(crate::scheduler::CompressParams {
            input_path: &inp_file,
            output_path: &trailing,
            allow_overwrite: true,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: Some(1),
            preset: crate::codec::Preset::Fast,
            auto_codec: false,
            format: ContainerFormat::Sqz,
            block_size: Some(4096),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: crate::scheduler::ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &nodes,
            quiet: true,
        })
        .unwrap_err();
        assert!(
            format!("{:#}", err).contains("path separator"),
            "trailing separator output must fail: {:#}",
            err
        );
    }

    // (#2) Root permission restoration failure tracked as pending post-publish work and retried without re-publishing
    #[cfg(unix)]
    {
        let root_new = dir.join("root_chmod_pending_out");
        let manifest = vec![crate::container::PackedFileEntry {
            rel_path: "hello.txt".into(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut u =
            crate::archiver::MultiFileUnpacker::prepare(&root_new, &manifest, 5, false).unwrap();
        u.write_slab(0, b"WORLD").unwrap();
        let err = u.commit_with_root_chmod_failure(true).unwrap_err();
        assert!(format!("{:#}", err).contains("root permission restoration"));
        assert!(u.has_pending_post_publish_work());
        let report = u.pending_post_publish_report().unwrap();
        assert!(
            report.contains("hello.txt")
                && report.contains("already published")
                && report.contains("root")
        );
        assert_eq!(fs::read(root_new.join("hello.txt")).unwrap(), b"WORLD");
        // Retry succeeds cleanly without renaming already-published files!
        u.commit().unwrap();
        assert!(!u.has_pending_post_publish_work());
        assert!(u.pending_post_publish_report().is_none());
    }

    // (#20) Handle-bound benchmark scratch cleanup never deletes a replaced directory at the same path
    #[cfg(unix)]
    {
        let work_parent = dir.join("bench_work_parent");
        fs::create_dir_all(&work_parent).unwrap();
        let fake_in = dir.join("bench_in.bin");
        fs::write(&fake_in, b"abc").unwrap();
        let (scratch_path, guard) =
            crate::resource::create_pinned_bench_scratch_dir(&work_parent, &fake_in).unwrap();
        fs::write(scratch_path.join("local.sqz"), b"temp").unwrap();
        // Simulate entry replacement at `scratch_path`
        let moved_orig = work_parent.join("moved_orig");
        fs::rename(&scratch_path, &moved_orig).unwrap();
        fs::create_dir_all(&scratch_path).unwrap();
        fs::write(scratch_path.join("victim.txt"), b"DO_NOT_DELETE").unwrap();
        drop(guard);
        // Original pinned inode contents were cleaned, while replacement dir + victim remain untouched!
        assert!(!moved_orig.join("local.sqz").exists());
        assert_eq!(
            fs::read(scratch_path.join("victim.txt")).unwrap(),
            b"DO_NOT_DELETE"
        );
    }

    // (#25 & #27) Token security counts non-whitespace chars; legacy vs v2 cluster.conf backslash parsing
    {
        assert!(crate::resource::validate_token_security("ab    cd").is_err());
        assert!(crate::resource::validate_token_security("abcd efgh").is_ok());
        // Legacy cluster.conf without format header preserves literal backslash inside double quotes
        // and keeps legacy nested quote stripping (`"'secret'"` -> `secret`), while v2 keeps inner quotes literal!
        let legacy_conf = dir.join("legacy.conf");
        fs::write(&legacy_conf, "token = \"abc\\defgh\"\n").unwrap();
        let loaded_legacy = crate::resource::load_cluster_file(&legacy_conf).unwrap();
        assert_eq!(loaded_legacy.token.as_deref(), Some("abc\\defgh"));
        let legacy_nested = dir.join("legacy_nested.conf");
        fs::write(&legacy_nested, "token = \"'legacy_nested_tok'\"\n").unwrap();
        let loaded_legacy_nested = crate::resource::load_cluster_file(&legacy_nested).unwrap();
        assert_eq!(
            loaded_legacy_nested.token.as_deref(),
            Some("legacy_nested_tok"),
            "Pass-21 #9: Unversioned legacy config MUST strip nested quote layers as in v1 loader"
        );
        // v2 cluster.conf unescapes \\ and \" losslessly and preserves literal inner single quotes
        let v2_conf = dir.join("v2.conf");
        fs::write(
            &v2_conf,
            "# crushgrid-config-format: 2\ntoken = \"abc\\\\\\\"defgh\"\n",
        )
        .unwrap();
        let loaded_v2 = crate::resource::load_cluster_file(&v2_conf).unwrap();
        assert_eq!(loaded_v2.token.as_deref(), Some("abc\\\"defgh"));
        let v2_nested = dir.join("v2_nested.conf");
        fs::write(
            &v2_nested,
            "# crushgrid-config-format: 2\ntoken = \"'v2_literal_tok'\"\n",
        )
        .unwrap();
        let loaded_v2_nested = crate::resource::load_cluster_file(&v2_nested).unwrap();
        assert_eq!(
            loaded_v2_nested.token.as_deref(),
            Some("'v2_literal_tok'"),
            "Pass-21 #9: v2 config MUST keep inner single quotes literal"
        );
    }

    // (#18) Protocol helper distinguishes handshake timeouts from authentication failures
    {
        let timeout_err: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timed out").into();
        let wrapped_timeout = timeout_err.context("reading HelloServer");
        assert!(crate::protocol::is_handshake_timeout_error(
            &wrapped_timeout
        ));
        let auth_err = anyhow::anyhow!("authentication rejected by worker");
        assert!(!crate::protocol::is_handshake_timeout_error(&auth_err));
    }

    // (#21) Worker rejects nonempty or unauthenticated Shutdown frame (returns error instead of clean close)
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tok = "pass15_shutdown_auth_token_99";
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.into(),
            max_threads: 1,
            max_mem_bytes: 32 * 1024 * 1024,
            max_frame_bytes: 2 * 1024 * 1024,
            allow_auth_only: false,
        };
        let mem_budget = ByteBudget::new(32 * 1024 * 1024);
        let caps = crate::resource::local_worker_caps(Some(1), Some(32 * 1024 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let cfg_srv = cfg.clone();
        let caps_srv = caps.clone();
        let pool_srv = pool.clone();
        let budget_srv = mem_budget.clone();
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            crate::worker::handle_connection_with_io_timeout(
                s,
                "bad-shutdown-peer",
                &cfg_srv,
                &caps_srv,
                pool_srv,
                budget_srv,
                std::time::Duration::from_secs(2),
            )
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut cipher, _) =
            client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 32).unwrap();
        let mut non_empty = b"tamper".to_vec();
        let hdr = FrameHeader {
            msg_type: MsgType::Shutdown,
            codec: 0,
            level: 0,
            flags: 0,
            chunk_id: 0,
            orig_len: 0,
            payload_len: non_empty.len() as u32,
            xxh3: 0,
        };
        cipher.write_frame(&mut cli, hdr, &mut non_empty).unwrap();
        let srv_res = srv.join().unwrap();
        assert!(
            srv_res.is_err(),
            "nonempty Shutdown frame must be rejected as protocol error"
        );

        // Pass-22 #9: Unauthenticated empty Shutdown frame MUST fail authentication (independent of payload length),
        // while a valid authenticated empty Shutdown frame exits cleanly as the control.
        let run_empty_shutdown = |tamper_tag: bool| -> anyhow::Result<()> {
            let l_e = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_e = l_e.local_addr().unwrap();
            let c_e = cfg.clone();
            let caps_e = caps.clone();
            let p_e = pool.clone();
            let b_e = mem_budget.clone();
            let s_e = thread::spawn(move || {
                let (sock, _) = l_e.accept().unwrap();
                crate::worker::handle_connection_with_io_timeout(
                    sock,
                    "empty-shutdown-peer",
                    &c_e,
                    &caps_e,
                    p_e,
                    b_e,
                    std::time::Duration::from_secs(2),
                )
            });
            let mut cli_e = TcpStream::connect(a_e).unwrap();
            let (mut ciph_e, _) =
                client_handshake(&mut cli_e, tok, SecurityMode::Aead, 0, 1, 32).unwrap();
            let empty_hdr = FrameHeader {
                msg_type: MsgType::Shutdown,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 0,
                orig_len: 0,
                payload_len: 0,
                xxh3: 0,
            };
            let mut wire = Vec::new();
            let mut empty_payload = Vec::new();
            ciph_e
                .write_frame(&mut wire, empty_hdr, &mut empty_payload)
                .unwrap();
            if tamper_tag {
                let last = wire.len() - 1;
                wire[last] ^= 0x01;
            }
            cli_e.write_all(&wire).unwrap();
            cli_e.flush().unwrap();
            s_e.join().unwrap()
        };
        assert!(
            run_empty_shutdown(true).is_err(),
            "Pass-22 #9: unauthenticated empty Shutdown frame must fail authentication"
        );
        assert!(
            run_empty_shutdown(false).is_ok(),
            "Pass-22 #9: valid authenticated empty Shutdown frame must exit cleanly"
        );
    }

    // (#22) Bounded memory admission stops waiting when deadline expires without cancelling worker-wide budget
    {
        let budget = ByteBudget::new(1024);
        let _hold = budget.acquire(1024).unwrap();
        let outcome = budget.acquire_until(
            512,
            std::time::Instant::now() + std::time::Duration::from_millis(40),
            || false,
        );
        assert!(matches!(
            outcome,
            crate::pool::BudgetAcquireOutcome::TimedOut
        ));
        drop(_hold);
        // Worker-wide budget remains active and admits subsequent requests!
        let ok = budget.acquire_until(
            512,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            || false,
        );
        assert!(matches!(ok, crate::pool::BudgetAcquireOutcome::Acquired(_)));
    }

    // (#28-#35) Natural-language parser Pass-15 fixes
    {
        let toks = |s: &str| -> Vec<String> { vec![s.to_string()] };
        // #28 empty explicit destination rejected (for both `into ""` and `to ""`)
        assert!(crate::nl::parse_natural_tokens(&toks("extract backup.sqz into \"\"")).is_err());
        assert!(crate::nl::parse_natural_tokens(&toks("compress report.txt to \"\"")).is_err());
        // #29 exclusion operands `"50%", "cpu"` and `"2G", "memory"` are not hijacked by resource parsing
        let p29_ex =
            crate::nl::parse_natural_tokens(&toks("pack ./data exclude \"50%\", \"cpu\"")).unwrap();
        assert!(
            !p29_ex.iter().any(|a| a == "--local-threads"),
            "got {:?}",
            p29_ex
        );
        let ex29: Vec<String> = p29_ex
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex29, vec!["50%", "cpu"]);
        let p29_mem =
            crate::nl::parse_natural_tokens(&toks("pack ./data exclude \"2G\", \"memory\""))
                .unwrap();
        assert!(
            !p29_mem.iter().any(|a| a == "--mem-limit"),
            "got {:?}",
            p29_mem
        );
        let p29_out =
            crate::nl::parse_natural_tokens(&toks("compress data.bin to 4_core_backup.sqz"))
                .unwrap();
        assert!(
            p29_out
                .windows(2)
                .any(|w| w[0] == "-o" && w[1] == "4_core_backup.sqz"),
            "got {:?}",
            p29_out
        );
        assert!(
            !p29_out.iter().any(|a| a == "--local-threads"),
            "got {:?}",
            p29_out
        );
        // #30 bench rejects explicit output
        assert!(crate::nl::parse_natural_tokens(&toks("benchmark sample.bin to out.sqz")).is_err());
        // #31 open archive with bare destination
        let p31 =
            crate::nl::parse_natural_tokens(&toks("open archive backup.sqz to restored")).unwrap();
        assert_eq!(p31[0], "unpack", "got {:?}", p31);
        assert!(p31.contains(&"backup.sqz".to_string()), "got {:?}", p31);
        assert!(
            p31.windows(2).any(|w| w[0] == "-o" && w[1] == "restored"),
            "got {:?}",
            p31
        );
        // #33 fractional CPU rejected
        assert!(
            crate::nl::parse_natural_tokens(&toks("compress sample.bin with 1.5 cpu")).is_err()
        );
        // #34 `archive` as noun after preposition does not flip extract intent to Compress
        let p34 = crate::nl::parse_natural_tokens(&toks("extract files from archive backup.sqz"))
            .unwrap();
        assert_eq!(p34[0], "unpack", "got {:?}", p34);
        assert!(p34.contains(&"backup.sqz".to_string()), "got {:?}", p34);
        // #35 comma-separated unquoted excludes split while quoted comma preserved
        let p35 = crate::nl::parse_natural_tokens(&toks(
            "pack ./src excluding *.tmp,*.bak, \"keep,comma.log\"",
        ))
        .unwrap();
        let ex: Vec<String> = p35
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex, vec!["*.tmp", "*.bak", "keep,comma.log"]);
    }
}

#[test]
fn test_pass16_audit_regressions() {
    let dir = temp_test_dir("pass16_audit");

    // (#1) Excluded canonical non-UTF-8 file is skipped while packed non-UTF-8 file is still rejected
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let d = dir.join("nonutf8_excl");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("good.txt"), b"hello").unwrap();
        let bad_path = d.join(std::ffi::OsStr::from_bytes(b"excl_\xff.sqz"));
        if fs::write(&bad_path, b"out").is_ok() {
            let bad_canon = fs::canonicalize(&bad_path).unwrap();
            let plan = crate::archiver::build_pack_plan(&d, &[bad_canon], &[])
                .expect("excluded non-UTF-8 canonical file must be skipped cleanly");
            assert_eq!(plan.files.len(), 1);
            assert_eq!(plan.files[0].rel_path, "good.txt");
            assert!(plan.skipped_count >= 1);
            assert!(
                crate::archiver::build_pack_plan(&d, &[], &[]).is_err(),
                "non-excluded non-UTF-8 file must still be rejected"
            );
        }
    }

    // (#15) Manifest validator rejects uncovered stream gaps (interior and trailing)
    {
        let gap_interior = vec![
            crate::container::PackedFileEntry {
                rel_path: "a.bin".into(),
                stream_offset: 0,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            },
            crate::container::PackedFileEntry {
                rel_path: "b.bin".into(),
                stream_offset: 6,
                size: 4,
                mtime_secs: 0,
                is_dir: false,
            },
        ];
        let err_int = crate::archiver::validate_manifest_preflight(&gap_interior, 10).unwrap_err();
        assert!(
            format!("{:#}", err_int).contains("gap"),
            "expected interior gap error, got: {:#}",
            err_int
        );

        let gap_trailing = vec![crate::container::PackedFileEntry {
            rel_path: "a.bin".into(),
            stream_offset: 0,
            size: 4,
            mtime_secs: 0,
            is_dir: false,
        }];
        let err_trail =
            crate::archiver::validate_manifest_preflight(&gap_trailing, 10).unwrap_err();
        assert!(
            format!("{:#}", err_trail).contains("gap")
                || format!("{:#}", err_trail).contains("cover"),
            "expected trailing gap error, got: {:#}",
            err_trail
        );
    }

    // (#14) LZ4 encode working memory is non-zero and shared with wire shrink max bytes
    {
        let lz4_wm = crate::codec::codec_encode_working_mem(CodecId::Lz4, 65536, 1);
        assert!(
            lz4_wm >= 16 * 1024,
            "expected non-zero LZ4 working mem, got {}",
            lz4_wm
        );
        assert_eq!(
            crate::codec::codec_encode_working_mem(CodecId::Raw, 65536, 1),
            0
        );
    }

    // (#19) ByteBudget::acquire_until checks deadline before granting reservation
    {
        let budget = crate::pool::ByteBudget::new(1024);
        let past = std::time::Instant::now() - std::time::Duration::from_millis(5);
        assert!(matches!(
            budget.acquire_until(16, past, || false),
            crate::pool::BudgetAcquireOutcome::TimedOut
        ));
    }

    // (#22) run_net_bench rejects unrepresentable usize::MAX sizes cleanly before connecting
    {
        let spec = crate::resource::NodeSpec::parse("127.0.0.1:1:threads=1").unwrap();
        let err = crate::scheduler::run_net_bench(
            &[spec],
            "0".repeat(64).as_str(),
            SecurityMode::Aead,
            usize::MAX,
        )
        .unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("too large") || msg.contains("cannot be represented"),
            "expected size/deadline validation error for usize::MAX, got: {}",
            msg
        );
    }

    // (#28, #30, #31) format_init_guidance deduplicates remote binds, emits `--cluster=<path>`, and warns on --force even for new files
    {
        let dash_conf = Path::new("-weird.conf");
        let msg = crate::resource::format_init_guidance(
            dash_conf,
            &[
                (crate::resource::RemoteBindFamily::Ipv4, "7878".into()),
                (crate::resource::RemoteBindFamily::Ipv4, "7878".into()),
            ],
            SecurityMode::Aead,
            false,
            false,
            false,
            true,
        );
        assert_eq!(
            msg.matches("0.0.0.0:7878").count(),
            1,
            "duplicate remote binds must be deduplicated, got:\n{}",
            msg
        );
        assert!(
            msg.contains("crushgrid probe --cluster="),
            "expected single --cluster=<path> arg for dash-leading paths, got:\n{}",
            msg
        );
        assert!(
            msg.contains("Stop any already-running `crushgrid worker`"),
            "--force write with remote peers must emit worker restart guidance even when existed_before=false, got:\n{}",
            msg
        );
    }

    // (#34-#38) Natural-language parser Pass-16 regressions
    {
        // #34 Single-sentence comma-separated exclusion list vs quoted/shell-argv literal comma preservation
        let single_comma = vec!["pack ./src excluding *.tmp,*.bak, dist/".to_string()];
        let p34_m = crate::nl::parse_natural_tokens(&single_comma).unwrap();
        let ex34: Vec<String> = p34_m
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex34, vec!["*.tmp", "*.bak", "dist/"]);

        let argv_conj: Vec<String> = ["pack", "./data", "excluding", "cache", "and", "a,b"]
            .into_iter()
            .map(String::from)
            .collect();
        let p34_a = crate::nl::parse_natural_tokens(&argv_conj).unwrap();
        let ex34a: Vec<String> = p34_a
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex34a, vec!["cache", "a,b"]);

        let quoted_single = vec!["pack ./src excluding \"keep,comma.log\"".to_string()];
        let p34_q = crate::nl::parse_natural_tokens(&quoted_single).unwrap();
        let ex34q: Vec<String> = p34_q
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex34q, vec!["keep,comma.log"]);

        // #35 `local only` continuation after bare extraction destination
        let p35 =
            crate::nl::parse_natural_tokens(&["extract backup.sqz to restored local only".into()])
                .unwrap();
        assert_eq!(p35[0], "unpack", "got {:?}", p35);
        assert!(
            p35.contains(&"--local".to_string()),
            "expected --local, got {:?}",
            p35
        );
        assert!(
            p35.windows(2).any(|w| w[0] == "-o" && w[1] == "restored"),
            "expected -o restored, got {:?}",
            p35
        );

        // #36 Empty/missing exclusion pattern after cue rejected
        assert!(crate::nl::parse_natural_tokens(&["pack ./src excluding".into()]).is_err());
        assert!(crate::nl::parse_natural_tokens(&["pack ./src excluding \"\"".into()]).is_err());

        // #37 Unquoted resource value (e.g. `2G` / `50%`) never mistaken for input path in any pass
        assert!(crate::nl::parse_natural_tokens(&["compress with 50% cpu".into()]).is_err());
        assert!(crate::nl::parse_natural_tokens(&["compress with 2G memory".into()]).is_err());

        // #38 Possessive/demonstrative `your`/`that`/`our` before `archive` keeps noun reading (extract/unpack)
        for (phrase, expected_sub) in [
            ("extract your archive backup.sqz", "unpack"),
            ("open that archive backup.sqz", "unpack"),
            ("decompress our archive backup.sqz", "decompress"),
        ] {
            let p38 = crate::nl::parse_natural_tokens(&[phrase.into()]).unwrap();
            assert_eq!(p38[0], expected_sub, "phrase {:?} got {:?}", phrase, p38);
            assert!(
                p38.contains(&"backup.sqz".to_string()),
                "phrase {:?} got {:?}",
                phrase,
                p38
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass17_audit_regressions() {
    use crate::pool::ByteBudget;
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = temp_test_dir("pass17_audit");

    // (#3) probe_nodes validates ProbeResp header/chunk_id/len and rejects authenticated Error frames
    {
        let tok = "Pass17ProbeValidateTok!!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let caps = crate::resource::local_worker_caps(Some(2), Some(64 * 1024 * 1024));
            let (mut cipher, _, _, _) =
                crate::protocol::server_handshake(&mut s, tok, false, &caps).unwrap();
            let mut buf = Vec::new();
            let h0 = cipher
                .read_frame_into(&mut s, &mut buf, 4 * 1024 * 1024)
                .unwrap();
            cipher
                .write_frame(
                    &mut s,
                    FrameHeader {
                        msg_type: MsgType::ProbeResp,
                        codec: 0,
                        level: 0,
                        flags: 0,
                        chunk_id: h0.chunk_id,
                        orig_len: buf.len() as u32,
                        payload_len: buf.len() as u32,
                        xxh3: 0,
                    },
                    &mut buf,
                )
                .unwrap();
            let h1 = cipher
                .read_frame_into(&mut s, &mut buf, 4 * 1024 * 1024)
                .unwrap();
            let mut err_msg = b"probe rejected".to_vec();
            cipher
                .write_frame(
                    &mut s,
                    FrameHeader {
                        msg_type: MsgType::Error,
                        codec: 0,
                        level: 0,
                        flags: crate::protocol::FLAG_ADMISSION_ERR,
                        chunk_id: h1.chunk_id,
                        orig_len: 0,
                        payload_len: err_msg.len() as u32,
                        xxh3: 0,
                    },
                    &mut err_msg,
                )
                .unwrap();
        });
        let spec = NodeSpec {
            target: addr.to_string(),
            is_local: false,
            threads: ThreadAlloc::Auto,
            mem_bytes: None,
            bw_limit_bps: None,
            streams: 1,
            streams_explicit: false,
            enabled: true,
        };
        let probed = crate::scheduler::probe_nodes(&[spec], tok, SecurityMode::Aead);
        srv.join().unwrap();
        assert_eq!(probed.len(), 1);
        assert!(
            !probed[0].reachable,
            "worker returning Error to bandwidth probe must not be marked reachable"
        );
        assert!(
            probed[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("expected ProbeResp")),
            "expected protocol error in probe result, got: {:?}",
            probed[0].error
        );
    }

    // (#5) Named exclusions skip excluded subtrees containing non-UTF-8 filenames before normalization,
    // while non-excluded non-UTF-8 paths are still rejected.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let tree = dir.join("excl_nonutf8");
        fs::create_dir_all(tree.join("cache")).unwrap();
        fs::create_dir_all(tree.join("keep")).unwrap();
        fs::write(tree.join("keep").join("ok.txt"), b"hello").unwrap();
        let bad_in_cache = tree
            .join("cache")
            .join(std::ffi::OsStr::from_bytes(b"bad_\xff_name.bin"));
        if fs::write(&bad_in_cache, b"skip-me").is_ok() {
            let packed = crate::archiver::build_pack_plan(&tree, &[], &["cache".to_string()])
                .expect("excluded subtree with non-UTF-8 descendant must be skipped cleanly");
            let file_count = packed.files.iter().filter(|e| !e.is_dir).count();
            assert_eq!(file_count, 1);

            let bad_in_keep = tree
                .join("keep")
                .join(std::ffi::OsStr::from_bytes(b"bad_\xfe_keep.bin"));
            if fs::write(&bad_in_keep, b"must-fail").is_ok() {
                let err = crate::archiver::build_pack_plan(&tree, &[], &["cache".to_string()])
                    .err()
                    .expect("non-excluded non-UTF-8 file must still be rejected");
                assert!(
                    format!("{:#}", err).contains("UTF-8")
                        || format!("{:#}", err).contains("utf-8"),
                    "expected non-UTF-8 rejection error, got: {:#}",
                    err
                );
            }
        }
    }

    // (#12) ByteBudget::acquire_until rechecks should_abort outside the lock after waking
    {
        let budget = ByteBudget::new(100);
        let held = budget.acquire(80).unwrap();
        let abort_flag = Arc::new(AtomicBool::new(false));
        let budget_c = budget.clone();
        let abort_c = Arc::clone(&abort_flag);
        let waiter = thread::spawn(move || {
            budget_c.acquire_until(
                50,
                std::time::Instant::now() + std::time::Duration::from_secs(2),
                || abort_c.load(Ordering::Acquire),
            )
        });
        let parked = budget.wait_until_waiting(1, std::time::Duration::from_secs(1));
        if !parked {
            abort_flag.store(true, Ordering::Release);
            budget.cancel();
            drop(held);
            let _ = waiter.join();
            panic!("waiter thread did not park on ByteBudget::acquire_until within 1s");
        }
        abort_flag.store(true, Ordering::Release);
        drop(held);
        let outcome = waiter.join().unwrap();
        assert!(
            matches!(outcome, crate::pool::BudgetAcquireOutcome::Aborted),
            "woken waiter must recheck should_abort before acquiring memory"
        );
    }

    // (#13) Worker oversized ProbeReq sets drain_after_tx so client reliably receives admission Error
    {
        let tok = "Pass17ProbeDrainTok!!!!!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(32 * 1024 * 1024);
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 1,
            max_mem_bytes: 32 * 1024 * 1024,
            max_frame_bytes: 64 * 1024 * 1024,
            allow_auth_only: false,
        };
        let caps = crate::resource::local_worker_caps(Some(1), Some(32 * 1024 * 1024));
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            crate::worker::handle_connection_with_io_timeout(
                s,
                "oversized-probe-peer",
                &cfg,
                &caps,
                pool,
                mem_budget,
                std::time::Duration::from_secs(2),
            )
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let (mut cipher, _) =
            client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 32).unwrap();
        let hdr = FrameHeader {
            msg_type: MsgType::ProbeReq,
            codec: 0,
            level: 0,
            flags: crate::protocol::FLAG_AEAD,
            chunk_id: 77,
            orig_len: 9 * 1024 * 1024,
            payload_len: 9 * 1024 * 1024,
            xxh3: 0,
        };
        cli.write_all(&hdr.encode()).unwrap();
        let _ = cli.write_all(&vec![0x55u8; 64 * 1024]);
        let mut resp = Vec::new();
        let rh = cipher
            .read_frame_into(&mut cli, &mut resp, 1024 * 1024)
            .unwrap();
        assert_eq!(rh.msg_type, MsgType::Error);
        assert_ne!(rh.flags & crate::protocol::FLAG_ADMISSION_ERR, 0);
        assert!(String::from_utf8_lossy(&resp).contains("exceeds cap"));
        let _ = cli.shutdown(std::net::Shutdown::Both);
        let _ = srv.join();
    }

    // (#14) Partial vectored writes via IoSlice::advance_slices deliver exact AEAD frame bytes
    {
        struct ChunkedWriter {
            out: Vec<u8>,
            step: usize,
        }
        impl Write for ChunkedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.step);
                self.out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
                let mut rem = self.step;
                let mut wrote = 0;
                for s in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = s.len().min(rem);
                    self.out.extend_from_slice(&s[..take]);
                    wrote += take;
                    rem -= take;
                }
                Ok(wrote)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let key = [0x33u8; 32];
        let mut tx = crate::protocol::StreamCipher::new(key, SecurityMode::Aead, 0, true);
        let mut rx = crate::protocol::StreamCipher::new(key, SecurityMode::Aead, 0, false);
        let mut w = ChunkedWriter {
            out: Vec::new(),
            step: 7,
        };
        let orig = b"partial vectored IoSlice::advance_slices payload 0123456789".to_vec();
        let mut send_buf = orig.clone();
        tx.write_frame(
            &mut w,
            FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 9,
                orig_len: send_buf.len() as u32,
                payload_len: send_buf.len() as u32,
                xxh3: 0,
            },
            &mut send_buf,
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(w.out);
        let mut dec = Vec::new();
        let rh = rx.read_frame_into(&mut cursor, &mut dec, 1024).unwrap();
        assert_eq!(rh.chunk_id, 9);
        assert_eq!(dec, orig);
    }

    // (#15, #16, #17, #19) Natural-language parser Pass-17 regressions
    {
        let p15 =
            crate::nl::parse_natural_tokens(&["pack ./data excluding cache, output, tmp".into()])
                .unwrap();
        let ex15: Vec<String> = p15
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex15, vec!["cache", "output", "tmp"], "got {:?}", p15);

        let p15_out =
            crate::nl::parse_natural_tokens(
                &["pack ./data excluding cache to ./backup.sqz".into()],
            )
            .unwrap();
        let ex15_out: Vec<String> = p15_out
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex15_out, vec!["cache"]);
        assert!(
            p15_out
                .windows(2)
                .any(|w| w[0] == "-o" && w[1] == "./backup.sqz"),
            "got {:?}",
            p15_out
        );

        let nl_dir = dir.join("nl_mem_16");
        fs::create_dir_all(&nl_dir).unwrap();
        fs::write(nl_dir.join("report final"), b"payload").unwrap();
        let err16 = crate::nl::parse_natural_tokens_in_dir(
            &["compress \"report final\" using 2.5Q ram".into()],
            &nl_dir,
        )
        .expect_err(
            "malformed 2.5Q ram must fail memory validation instead of becoming input path",
        );
        assert!(
            format!("{:#}", err16).contains("invalid memory limit"),
            "expected invalid memory limit error, got: {:#}",
            err16
        );
        let ok16 = crate::nl::parse_natural_tokens_in_dir(
            &["compress \"report final\" using 2.5G ram".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(ok16.contains(&"report final".to_string()), "got {:?}", ok16);
        assert!(
            ok16.windows(2)
                .any(|w| w[0] == "--mem-limit" && w[1] == "2.5G"),
            "got {:?}",
            ok16
        );

        let p17 =
            crate::nl::parse_natural_tokens(&["extract backup.sqz to restored and verify".into()])
                .unwrap();
        assert_eq!(
            p17,
            vec!["unpack", "backup.sqz", "-o", "restored"],
            "extract ... to restored and verify must retain -o restored"
        );

        let p17_purpose =
            crate::nl::parse_natural_tokens(&["compress ./data to save space".into()]).unwrap();
        assert!(
            !p17_purpose.contains(&"-o".to_string()),
            "purpose clause must not set -o, got {:?}",
            p17_purpose
        );

        let p19 =
            crate::nl::parse_natural_tokens(&["pack ./data excluding cache,\"old,logs\"".into()])
                .unwrap();
        let ex19: Vec<String> = p19
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex19, vec!["cache", "old,logs"], "got {:?}", p19);

        let p19_join =
            crate::nl::parse_natural_tokens(&["compress \"./logs\"/audit.log".into()]).unwrap();
        assert!(
            p19_join.contains(&"./logs/audit.log".to_string()),
            "got {:?}",
            p19_join
        );
    }

    // (#24) MIT-NOTICES.txt includes rand_chacha, ppv-lite86, and zerocopy
    {
        let notices = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("LICENSES/MIT-NOTICES.txt"),
        )
        .unwrap();
        for crate_name in ["rand_chacha", "ppv-lite86", "zerocopy"] {
            assert!(
                notices.contains(&format!("=== {} ", crate_name)),
                "LICENSES/MIT-NOTICES.txt missing entry for {}",
                crate_name
            );
        }
    }
}

#[test]
fn test_pass18_audit_regressions() {
    use crate::codec::{
        CodecId, Preset, codec_compress_output_bound, compress_block, wire_expand_lz4_upto,
        wire_expand_zstd1_upto, wire_shrink_zstd1,
    };
    use crate::container::{ContainerFormat, PackedFileEntry};
    use crate::pool::ByteBudget;
    use crate::protocol::{
        FLAG_ADMISSION_ERR, FrameHeader, MsgType, SecurityMode, WireCodec, WorkerCaps,
        server_handshake,
    };
    use crate::resource::{NodeSpec, ProbedNode};
    use crate::scheduler::{
        CompressParams, ScheduleMode, compute_response_start_timeout, run_compress,
    };
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    let dir = temp_test_dir("pass18_regs");

    // (#10) Lzma2 & Lzma2Bcj compress_block output capacity never exceeds reserved codec_compress_output_bound
    {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut incompressible = vec![0u8; 192 * 1024];
        for b in &mut incompressible {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 56) as u8;
        }
        for codec in [CodecId::Lzma2, CodecId::Lzma2Bcj] {
            let bound = codec_compress_output_bound(codec, incompressible.len());
            let out = compress_block(codec, 1, &incompressible).unwrap();
            assert!(
                out.capacity() <= bound,
                "{:?} output capacity {} exceeded reserved codec_compress_output_bound {}",
                codec,
                out.capacity(),
                bound
            );
        }
    }

    // (#19) Wire-wrapped decode helpers accept stored slabs shorter than orig_len while enforcing max cap
    {
        let orig_len = 64 * 1024;
        let raw = vec![b'A'; orig_len];
        let stored_slab = compress_block(CodecId::Zstd, 3, &raw).unwrap();
        assert!(stored_slab.len() < orig_len);
        let zstd_wrapped = wire_shrink_zstd1(&stored_slab).unwrap();
        assert_eq!(
            wire_expand_zstd1_upto(&zstd_wrapped, orig_len).unwrap(),
            stored_slab
        );
        assert!(
            wire_expand_zstd1_upto(&zstd_wrapped, stored_slab.len().saturating_sub(1)).is_err()
        );

        let lz4_wrapped = lz4_flex::block::compress_prepend_size(&stored_slab);
        assert_eq!(
            wire_expand_lz4_upto(&lz4_wrapped, orig_len).unwrap(),
            stored_slab
        );
        assert!(wire_expand_lz4_upto(&lz4_wrapped, stored_slab.len().saturating_sub(1)).is_err());
    }

    // (#23) auto_mem_limit_mb_for never overflows usize when converted to bytes
    {
        let mb = crate::resource::auto_mem_limit_mb_for(u32::MAX);
        assert!(mb.checked_mul(1024 * 1024).is_some());
        assert!(mb <= 4096);
    }

    // (#17) Response-start timeout separates compute headroom from fixed frame_io_timeout
    {
        let fio = Duration::from_secs(20);
        let heavy_start = compute_response_start_timeout(fio, 8 * 1024 * 1024, true);
        let fast_start = compute_response_start_timeout(fio, 8 * 1024 * 1024, false);
        assert!(
            heavy_start >= Duration::from_secs(120),
            "heavy encode response-start budget {:?} must leave generous worker compute headroom",
            heavy_start
        );
        assert!(
            fast_start > fio,
            "fast response-start budget {:?} must exceed fixed frame I/O timeout {:?}",
            fast_start,
            fio
        );
    }

    // (#15) StagedSingleFile binds publication to setup-time parent directory and fails if parent is rotated
    #[cfg(unix)]
    {
        let out_parent = dir.join("out_parent");
        let rotated_parent = dir.join("out_parent_rotated");
        fs::create_dir(&out_parent).unwrap();
        let dst = out_parent.join("archive.sqz");
        let mut staged = crate::scheduler::StagedSingleFile::create_for_test(&dst, true).unwrap();
        staged.write_bytes_for_test(b"STAGED_PAYLOAD").unwrap();
        // Rotate original parent away and create a replacement directory at the same path
        fs::rename(&out_parent, &rotated_parent).unwrap();
        fs::create_dir(&out_parent).unwrap();
        let replacement_existing = out_parent.join("archive.sqz");
        fs::write(&replacement_existing, b"REPLACEMENT_DIR_FILE").unwrap();

        let err = staged
            .publish()
            .expect_err("rotated output parent directory must fail publication");
        assert!(
            format!("{:#}", err).contains("rotated or replaced"),
            "unexpected rotation error: {:#}",
            err
        );
        assert_eq!(
            fs::read(&replacement_existing).unwrap(),
            b"REPLACEMENT_DIR_FILE",
            "replacement directory file must remain completely untouched"
        );
    }

    // (#3) Existing private destination under search-only parent (0111) unpacks cleanly on Linux
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            let search_parent = dir.join("search_only_parent");
            let existing_dest = search_parent.join("existing_dest");
            fs::create_dir_all(&existing_dest).unwrap();
            fs::set_permissions(&search_parent, fs::Permissions::from_mode(0o111)).unwrap();

            let entry = PackedFileEntry {
                rel_path: "sub/deep/hello.txt".to_string(),
                size: 5,
                stream_offset: 0,
                mtime_secs: 0,
                is_dir: false,
            };
            let unpack_res = (|| -> anyhow::Result<()> {
                let mut u =
                    crate::archiver::MultiFileUnpacker::prepare(&existing_dest, &[entry], 5, true)?;
                u.write_slab(0, b"hello")?;
                u.commit()?;
                Ok(())
            })();
            // Restore parent permissions before assertions/cleanup
            let _ = fs::set_permissions(&search_parent, fs::Permissions::from_mode(0o755));
            unpack_res.expect(
                "extraction into existing destination under search-only parent must succeed",
            );
            assert_eq!(
                fs::read(existing_dest.join("sub/deep/hello.txt")).unwrap(),
                b"hello"
            );
        }
    }

    // (#9) Pack preflight and unpack share matching staging metadata budget accounting
    {
        let mut big_files = Vec::new();
        // ~180k tiny entries with long paths would pass old bare-entry check if staging wasn't charged,
        // verify preflight rejects manifests whose staging metadata exceeds MAX_MANIFEST_METADATA_BYTES.
        let prefix = "a".repeat(200);
        for i in 0..75_000usize {
            big_files.push(PackedFileEntry {
                rel_path: format!("{}/{:06}.txt", prefix, i),
                size: 1,
                stream_offset: i as u64,
                mtime_secs: 0,
                is_dir: false,
            });
        }
        let preflight_err = crate::archiver::validate_manifest_preflight(&big_files, 75_000);
        assert!(
            preflight_err.is_err(),
            "pack preflight must account for per-file unpack staging metadata budget"
        );
    }

    // (#11) Unexpected frame type matching a pending chunk_id leaves pending attempt for stream recovery
    {
        let tok = "Pass18UnexpectedFrameTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let caps = WorkerCaps {
            hostname: "p18-unexp".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 1,
            max_threads: 1,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let srv = thread::spawn(move || {
            // Connection 1: send unexpected MsgType::ProbeResp with the pending chunk_id!
            let (mut s1, _) = listener.accept().unwrap();
            let (mut c1, _, _, _) = server_handshake(&mut s1, tok, false, &caps).unwrap();
            let mut rx1 = Vec::new();
            let (hb, h) = c1.read_frame_header(&mut s1).unwrap();
            c1.read_frame_body_into(&mut s1, &hb, &h, &mut rx1, 16 * 1024 * 1024)
                .unwrap();
            let bad_hdr = FrameHeader {
                msg_type: MsgType::ProbeResp,
                codec: h.codec,
                level: h.level,
                flags: 0,
                chunk_id: h.chunk_id,
                orig_len: 0,
                payload_len: 0,
                xxh3: 0,
            };
            c1.write_frame(&mut s1, bad_hdr, &mut [])
                .expect("unexpected ProbeResp frame write must succeed");

            // Keep s1 open while waiting (with a bounded deadline) for Connection 2 so EOF-only recovery cannot pass!
            listener.set_nonblocking(true).unwrap();
            let retry_deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut s2 = loop {
                match listener.accept() {
                    Ok((conn, _)) => {
                        conn.set_nonblocking(false).unwrap();
                        break conn;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < retry_deadline,
                            "timed out waiting for retry connection while s1 stayed open"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept error waiting for retry connection: {}", e),
                }
            };
            drop(s1);
            let (mut c2, _, _, _) = server_handshake(&mut s2, tok, false, &caps).unwrap();
            let mut rx2 = Vec::new();
            loop {
                let Ok((hb2, h2)) = c2.read_frame_header(&mut s2) else {
                    break;
                };
                if h2.msg_type == MsgType::Shutdown {
                    break;
                }
                if c2
                    .read_frame_body_into(&mut s2, &hb2, &h2, &mut rx2, 16 * 1024 * 1024)
                    .is_err()
                {
                    break;
                }
                if h2.msg_type == MsgType::JobReq {
                    let cid = CodecId::from_u8(h2.codec).unwrap();
                    let mut out = compress_block(cid, h2.level as i32, &rx2).unwrap();
                    let rh = FrameHeader {
                        msg_type: MsgType::JobResp,
                        codec: h2.codec,
                        level: h2.level,
                        flags: 0,
                        chunk_id: h2.chunk_id,
                        orig_len: h2.orig_len,
                        payload_len: out.len() as u32,
                        xxh3: xxhash_rust::xxh3::xxh3_64(&out),
                    };
                    let _ = c2.write_frame(&mut s2, rh, &mut out);
                }
            }
        });

        let src = dir.join("unexp_src.bin");
        let dst = dir.join("unexp_dst.sqz");
        fs::write(&src, vec![0x42u8; 32 * 1024]).unwrap();
        let remote_only = vec![ProbedNode {
            spec: NodeSpec::parse(&format!("{}:threads=1,streams=1", addr)).unwrap(),
            caps: WorkerCaps {
                hostname: "p18-unexp".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "TestCPU".into(),
                total_threads: 1,
                max_threads: 1,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 1.0,
            probe_bw_mbps: 1000.0,
            reachable: true,
            error: None,
        }];
        run_compress(CompressParams {
            input_path: &src,
            output_path: &dst,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: Preset::Fast,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &remote_only,
            quiet: true,
        })
        .expect("unexpected response frame must trigger stream recovery instead of cancelling job");
        srv.join().unwrap();
    }

    // (#18 & Pass-19 #10) Worker rejecting 4 distinct chunks (0..4) with FLAG_ADMISSION_ERR + stream close
    // stays alive to complete chunk 4/5 remotely while a deferred fallback worker finishes rejected chunks 0..4!
    {
        let tok = "Pass18AdmissionKeepAlive!";
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let caps1 = WorkerCaps {
            hostname: "p18-adm".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 1,
            max_threads: 1,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let caps2 = WorkerCaps {
            hostname: "p18-fallback".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 1,
            max_threads: 1,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let completed_by_worker = Arc::new(AtomicUsize::new(0));
        let completed_s1 = completed_by_worker.clone();
        let completed_s2 = completed_by_worker.clone();
        let adm_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let adm_done_s1 = adm_done.clone();
        let rejected_ids = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
        let rejected_s1 = rejected_ids.clone();
        let rejected_s2 = rejected_ids.clone();
        let srv1 = thread::spawn(move || {
            listener1.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while std::time::Instant::now() < deadline {
                let (mut s, _) = match listener1.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if adm_done_s1.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("srv1 accept failed: {}", e),
                };
                s.set_nonblocking(false).unwrap();
                let Ok((mut c, _, _, _)) = server_handshake(&mut s, tok, false, &caps1) else {
                    break;
                };
                let mut rx = Vec::new();
                loop {
                    let Ok((hb, h)) = c.read_frame_header(&mut s) else {
                        break;
                    };
                    if h.msg_type == MsgType::Shutdown {
                        return;
                    }
                    if c.read_frame_body_into(&mut s, &hb, &h, &mut rx, 16 * 1024 * 1024)
                        .is_err()
                    {
                        break;
                    }
                    if h.msg_type == MsgType::JobReq {
                        if h.chunk_id < 4 {
                            rejected_s1.lock().unwrap().push(h.chunk_id);
                            let mut err_bytes =
                                b"job slab budget exceeds worker hard memory limit".to_vec();
                            let eh = FrameHeader {
                                msg_type: MsgType::Error,
                                codec: h.codec,
                                level: h.level,
                                flags: FLAG_ADMISSION_ERR,
                                chunk_id: h.chunk_id,
                                orig_len: 0,
                                payload_len: err_bytes.len() as u32,
                                xxh3: 0,
                            };
                            c.write_frame(&mut s, eh, &mut err_bytes).unwrap();
                            // Mirror real worker half-close drain so TCP RST does not discard the error frame
                            let _ = s.shutdown(std::net::Shutdown::Write);
                            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                            let mut sink = [0u8; 4096];
                            while let Ok(n) = std::io::Read::read(&mut s, &mut sink) {
                                if n == 0 {
                                    break;
                                }
                            }
                            break;
                        } else {
                            let cid = CodecId::from_u8(h.codec).unwrap();
                            let mut out = compress_block(cid, h.level as i32, &rx).unwrap();
                            let rh = FrameHeader {
                                msg_type: MsgType::JobResp,
                                codec: h.codec,
                                level: h.level,
                                flags: 0,
                                chunk_id: h.chunk_id,
                                orig_len: h.orig_len,
                                payload_len: out.len() as u32,
                                xxh3: xxhash_rust::xxh3::xxh3_64(&out),
                            };
                            c.write_frame(&mut s, rh, &mut out).unwrap();
                            completed_s1.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                }
            }
        });
        let srv2 = thread::spawn(move || {
            let (mut s, _) = listener2.accept().unwrap();
            // Hold off handshake until worker 1 has rejected chunks 0..4 and completed >=1 later chunk
            // (with bounded deadline so any regression fails cleanly at assertions instead of hanging).
            let gate_deadline = std::time::Instant::now() + Duration::from_secs(3);
            while std::time::Instant::now() < gate_deadline {
                if completed_s2.load(Ordering::Acquire) >= 1
                    && rejected_s2.lock().unwrap().len() >= 4
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let Ok((mut c, _, _, _)) = server_handshake(&mut s, tok, false, &caps2) else {
                return;
            };
            let mut rx = Vec::new();
            loop {
                let Ok((hb, h)) = c.read_frame_header(&mut s) else {
                    break;
                };
                if h.msg_type == MsgType::Shutdown {
                    break;
                }
                if c.read_frame_body_into(&mut s, &hb, &h, &mut rx, 16 * 1024 * 1024)
                    .is_err()
                {
                    break;
                }
                if h.msg_type == MsgType::JobReq {
                    let cid = CodecId::from_u8(h.codec).unwrap();
                    let mut out = compress_block(cid, h.level as i32, &rx).unwrap();
                    let rh = FrameHeader {
                        msg_type: MsgType::JobResp,
                        codec: h.codec,
                        level: h.level,
                        flags: 0,
                        chunk_id: h.chunk_id,
                        orig_len: h.orig_len,
                        payload_len: out.len() as u32,
                        xxh3: xxhash_rust::xxh3::xxh3_64(&out),
                    };
                    let _ = c.write_frame(&mut s, rh, &mut out);
                }
            }
        });

        let src = dir.join("adm_src.bin");
        let dst = dir.join("adm_dst.sqz");
        fs::write(&src, vec![0x33u8; 6 * 64 * 1024]).unwrap();
        let nodes = vec![
            ProbedNode {
                spec: NodeSpec::parse(&format!("{}:threads=1,streams=1", addr1)).unwrap(),
                caps: WorkerCaps {
                    hostname: "p18-adm".into(),
                    os_arch: "linux/x86_64".into(),
                    cpu_brand: "TestCPU".into(),
                    total_threads: 1,
                    max_threads: 1,
                    avail_mem_mb: 1024,
                    max_mem_mb: 512,
                },
                rtt_ms: 1.0,
                probe_bw_mbps: 1000.0,
                reachable: true,
                error: None,
            },
            ProbedNode {
                spec: NodeSpec::parse(&format!("{}:threads=1,streams=1", addr2)).unwrap(),
                caps: WorkerCaps {
                    hostname: "p18-fallback".into(),
                    os_arch: "linux/x86_64".into(),
                    cpu_brand: "TestCPU".into(),
                    total_threads: 1,
                    max_threads: 1,
                    avail_mem_mb: 1024,
                    max_mem_mb: 512,
                },
                rtt_ms: 2.0,
                probe_bw_mbps: 1000.0,
                reachable: true,
                error: None,
            },
        ];
        run_compress(CompressParams {
            input_path: &src,
            output_path: &dst,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: Preset::Fast,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &nodes,
            quiet: true,
        })
        .unwrap();
        adm_done.store(true, Ordering::Release);
        srv1.join().unwrap();
        srv2.join().unwrap();
        let mut rej = rejected_ids.lock().unwrap().clone();
        rej.sort_unstable();
        assert_eq!(
            rej,
            vec![0, 1, 2, 3],
            "chunks 0..=3 must each be rejected exactly once by worker 1"
        );
        assert!(
            completed_by_worker.load(Ordering::Acquire) >= 1,
            "worker 1 must survive 4 admission rejections and remotely complete chunk 4 or 5"
        );
    }

    // (#21, #22, #26) Natural-language parser: quoted input beats incidental prose file, argv commas intact, README quickstart local
    {
        let nl_dir = dir.join("nl_p18");
        fs::create_dir_all(&nl_dir).unwrap();
        fs::write(nl_dir.join("please"), b"incidental").unwrap();
        fs::write(nl_dir.join("release notes"), b"real target").unwrap();

        let p22 = crate::nl::parse_natural_tokens_in_dir(
            &["please compress \"release notes\"".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            p22.contains(&"release notes".to_string()) && !p22.contains(&"please".to_string()),
            "quoted input must beat incidental prose filename 'please', got {:?}",
            p22
        );

        let p21 = crate::nl::parse_natural_tokens(&[
            "compress ./logs locally as small as possible using 50% cpu".into(),
        ])
        .unwrap();
        assert!(p21.contains(&"--local".to_string()), "got {:?}", p21);
        assert!(
            p21.windows(2)
                .any(|w| w[0] == "--local-threads" && w[1] == "50%"),
            "got {:?}",
            p21
        );

        let p26: Vec<String> = ["pack", "./data", "excluding", "cache", "and", "a,b"]
            .into_iter()
            .map(String::from)
            .collect();
        let parsed26 = crate::nl::parse_natural_tokens(&p26).unwrap();
        let ex26: Vec<String> = parsed26
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(ex26, vec!["cache", "a,b"], "got {:?}", parsed26);
    }

    let _ = ByteBudget::new(1024);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pass19_audit_regressions() {
    use crate::archiver::MultiFileUnpacker;
    use crate::codec::{codec_compress_output_bound, compress_block, decompress_block};
    use crate::container::PackedFileEntry;
    use crate::protocol::{
        DeadlineTcp, FrameHeader, MsgType, SecurityMode, WireCodec, WorkerCaps, server_handshake,
    };
    use crate::resource::{NodeSpec, ProbedNode};
    use crate::scheduler::{
        CompressParams, DecompressParams, ScheduleMode, run_compress, run_decompress,
    };
    use crate::worker::{compute_wire_decompress_slab_bound, compute_worker_job_budget_bytes};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let dir = temp_test_dir("pass19_audit");

    // (#1) Unix exclusions preserve literal backslashes without skipping slash-separated directories
    #[cfg(unix)]
    {
        let root = dir.join("excl_bs");
        fs::create_dir_all(root.join("cache/old")).unwrap();
        fs::write(root.join("cache/old/keep.txt"), b"keep").unwrap();
        fs::write(root.join("cache\\old"), b"literal_bs").unwrap();
        let plan =
            crate::archiver::build_pack_plan(&root, &[], &["cache\\old".to_string()]).unwrap();
        let rels: Vec<&str> = plan.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(
            rels.contains(&"cache/old/keep.txt"),
            "Unix exclusion 'cache\\\\old' must NOT skip 'cache/old/keep.txt', got {:?}",
            rels
        );
        assert!(
            !rels.contains(&"cache\\old"),
            "Unix exclusion 'cache\\\\old' must still skip literal 'cache\\\\old', got {:?}",
            rels
        );
    }

    // (#2) Deep directory unpack commits and syncs created parent directories via compact index tracking
    {
        let out_dir = dir.join("deep_unpack");
        let deep_path = (0..12)
            .map(|i| format!("d{}", i))
            .collect::<Vec<_>>()
            .join("/")
            + "/leaf.txt";
        let entries = vec![PackedFileEntry {
            rel_path: deep_path.clone(),
            stream_offset: 0,
            size: 5,
            mtime_secs: 0,
            is_dir: false,
        }];
        let mut unpacker = MultiFileUnpacker::prepare(&out_dir, &entries, 5, true).unwrap();
        unpacker.write_slab(0, b"hello").unwrap();
        unpacker.commit().unwrap();
        assert_eq!(fs::read(out_dir.join(&deep_path)).unwrap(), b"hello");
    }

    // (#4) Linux O_PATH + /proc/self/fd retry path restores final dir permissions even after owner-read is removed
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let parent = dir.join("opath_parent");
        let child = parent.join("no_read_dir");
        fs::create_dir_all(&child).unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o300)).unwrap();
        let parent_f = fs::File::open(&parent).unwrap();
        let c_leaf = CString::new(std::ffi::OsStr::new("no_read_dir").as_bytes()).unwrap();
        let opath_fd = unsafe {
            libc::openat(
                parent_f.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )
        };
        assert!(
            opath_fd >= 0,
            "O_PATH open on 0300 dir must succeed on Linux"
        );
        let opath_f = unsafe { fs::File::from_raw_fd(opath_fd) };
        crate::archiver::linux_apply_and_verify_new_dir_permissions(
            None,
            &opath_f,
            true,
            "no_read_dir",
        )
        .expect("O_PATH /proc/self/fd retry must restore permissions on 0300 dir");
        drop(opath_f);
        let mode = fs::metadata(&child).unwrap().permissions().mode() & 0o777;
        assert_ne!(
            mode & 0o400,
            0,
            "restored dir should have owner-read again (got {:04o})",
            mode
        );
    }

    // (#6) Remote decode returning right-length corrupted bytes (xxh3 mismatch) fails before claiming chunk,
    // allowing local fallback to recover and extract intact output!
    {
        let src = dir.join("corrupt_remote_src.bin");
        let sqz = dir.join("corrupt_remote.sqz");
        let out = dir.join("corrupt_remote_out.bin");
        let mut x: u64 = 0x1234_5678_9abc_def0;
        let orig: Vec<u8> = (0..(16 * 256 * 1024))
            .map(|i| {
                if (i & 3) == 0 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                }
                ((x >> ((i & 3) * 8)) & 0x7F) as u8
            })
            .collect();
        fs::write(&src, &orig).unwrap();
        let local_only = vec![ProbedNode {
            spec: NodeSpec::parse("local:threads=1").unwrap(),
            caps: WorkerCaps {
                hostname: "local".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "Local".into(),
                total_threads: 1,
                max_threads: 1,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 0.0,
            probe_bw_mbps: 100_000.0,
            reachable: true,
            error: None,
        }];
        let tok = "Pass19CorruptRemoteTok!";
        run_compress(CompressParams {
            input_path: &src,
            output_path: &sqz,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Bzip3,
            level: 3,
            explicit_level: None,
            preset: Preset::Balanced,
            auto_codec: false,
            block_size: Some(256 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &local_only,
            quiet: true,
        })
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let corrupted_chunk = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
        let corrupted_chunk_s = corrupted_chunk.clone();
        let caps = WorkerCaps {
            hostname: "p19-corrupt".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 4,
            max_threads: 4,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let srv = thread::spawn(move || -> anyhow::Result<()> {
            listener.set_nonblocking(true)?;
            let dl = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < dl {
                let (mut s, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if corrupted_chunk_s.load(Ordering::Acquire) != u64::MAX {
                            return Ok(());
                        }
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                s.set_nonblocking(false)?;
                let (mut c, _, _, _) = server_handshake(&mut s, tok, false, &caps)?;
                let mut rx = Vec::new();
                loop {
                    let (hb, h) = match c.read_frame_header(&mut s) {
                        Ok(v) => v,
                        Err(_) if corrupted_chunk_s.load(Ordering::Acquire) != u64::MAX => {
                            return Ok(());
                        }
                        Err(e) => return Err(e),
                    };
                    if h.msg_type == MsgType::Shutdown {
                        return Ok(());
                    }
                    c.read_frame_body_into(&mut s, &hb, &h, &mut rx, 16 * 1024 * 1024)?;
                    if h.msg_type == MsgType::JobReq {
                        // Return exact expected byte length, but flip bytes so xxh3_64 mismatches!
                        let mut bad_out = vec![0xEEu8; h.orig_len as usize];
                        let rh = FrameHeader {
                            msg_type: MsgType::JobResp,
                            codec: h.codec,
                            level: h.level,
                            flags: 0,
                            chunk_id: h.chunk_id,
                            orig_len: h.orig_len,
                            payload_len: bad_out.len() as u32,
                            xxh3: 0,
                        };
                        c.write_frame(&mut s, rh, &mut bad_out)?;
                        corrupted_chunk_s.store(h.chunk_id, Ordering::Release);
                    }
                }
            }
            anyhow::bail!("mock remote server timed out without serving a JobReq");
        });
        let mut local_slow = local_only[0].clone();
        local_slow.spec = NodeSpec::parse("local:threads=1").unwrap();
        local_slow.caps.total_threads = 1;
        local_slow.caps.max_threads = 1;
        let nodes = vec![
            local_slow,
            ProbedNode {
                spec: NodeSpec::parse(&format!("{}:threads=4,streams=1", addr)).unwrap(),
                caps: WorkerCaps {
                    hostname: "p19-corrupt".into(),
                    os_arch: "linux/x86_64".into(),
                    cpu_brand: "TestCPU".into(),
                    total_threads: 4,
                    max_threads: 4,
                    avail_mem_mb: 1024,
                    max_mem_mb: 512,
                },
                rtt_ms: 0.1,
                probe_bw_mbps: 10000.0,
                reachable: true,
                error: None,
            },
        ];
        // Disable speculative hedging so a chunk dispatched to the mock remote can ONLY complete
        // after the scheduler receives, rejects, and requeues that specific chunk for local retry.
        let summary = run_decompress(DecompressParams {
            input_path: &sqz,
            output_path: &out,
            allow_overwrite: true,
            verify: false,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            token: tok,
            nodes: &nodes,
            quiet: true,
        })
        .expect("corrupted remote decode must fail before claiming produced_rx so local fallback recovers");
        srv.join()
            .expect("mock server thread panicked")
            .expect("mock server failed");
        let rejected_cid = corrupted_chunk.load(Ordering::Acquire);
        assert_ne!(
            rejected_cid,
            u64::MAX,
            "Pass-20 #8: mock remote MUST serve a corrupt JobResp for a concrete chunk"
        );
        let addr_str = addr.to_string();
        let remote_won: u64 = summary
            .node_stats
            .iter()
            .filter(|s| s.name.contains("p19-corrupt") || s.name.contains(&addr_str))
            .map(|s| s.chunks_won)
            .sum();
        let local_won: u64 = summary
            .node_stats
            .iter()
            .filter(|s| s.name.starts_with("local"))
            .map(|s| s.chunks_won)
            .sum();
        assert_eq!(
            remote_won, 0,
            "Pass-20 #8: scheduler MUST reject the corrupt remote chunk before local retry wins it (stats={:?})",
            summary.node_stats
        );
        assert_eq!(
            local_won, summary.chunks,
            "Pass-20 #8: local fallback MUST win all chunks including rejected chunk {} (stats={:?})",
            rejected_cid, summary.node_stats
        );
        assert_eq!(fs::read(&out).unwrap(), orig);
    }

    // (#12) Wire-wrapped Zstd decompress slab bound uses stored-slab limit (136 MiB), not 128 MiB decoded cap
    {
        let orig_128m = crate::container::MAX_ZST_SEEKABLE_DECODE_BYTES;
        let stored_136m = crate::container::MAX_ZST_SEEKABLE_STORED_BYTES;
        let bound = compute_wire_decompress_slab_bound(Some(CodecId::Zstd), orig_128m, stored_136m);
        assert!(
            bound > orig_128m && bound <= stored_136m,
            "128 MiB Zstd wire expansion bound ({}) must exceed 128 MiB decoded cap and fit 136 MiB stored cap",
            bound
        );
        let budget = compute_worker_job_budget_bytes(
            Some(CodecId::Zstd),
            true,
            false,
            true,
            false,
            false,
            1024 * 1024,
            orig_128m,
            0,
            stored_136m,
        );
        assert_eq!(budget, 1024 * 1024 + bound + orig_128m);
    }

    // (#13) DeadlineTcp::read/write return exact transferred bytes; verify_not_expired catches expiry at frame boundary
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").unwrap();
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        {
            let dl = std::time::Instant::now() + Duration::from_secs(2);
            let mut d_cli = DeadlineTcp::new(&mut cli, dl, "p19 deadline");
            let ping = b"ping";
            let mut written = 0;
            while written < ping.len() {
                let n = d_cli.write(&ping[written..]).unwrap();
                assert!(n > 0);
                written += n;
            }
            assert_eq!(written, ping.len());
            let mut got = [0u8; 4];
            let mut total = 0;
            while total < 4 {
                let n = d_cli.read(&mut got[total..]).unwrap();
                assert!(n > 0);
                total += n;
            }
            assert_eq!(&got, b"pong");
            d_cli.verify_not_expired().unwrap();
        }
        let expired_dl = std::time::Instant::now() - Duration::from_millis(1);
        let d_exp = DeadlineTcp::new(&mut cli, expired_dl, "p19 expired");
        assert_eq!(
            d_exp.verify_not_expired().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        peer.join().unwrap();
    }

    // (#14) PPMd compress_block stays strictly within codec_compress_output_bound without Vec growth overflow
    {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let incomp: Vec<u8> = (0..(128 * 1024))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xFF) as u8
            })
            .collect();
        let cap = codec_compress_output_bound(CodecId::Ppmd, incomp.len());
        let comp = compress_block(CodecId::Ppmd, 6, &incomp).unwrap();
        assert!(comp.len() <= cap && comp.capacity() <= cap);
        let dec = decompress_block(CodecId::Ppmd, &comp, incomp.len()).unwrap();
        assert_eq!(dec, incomp);
    }

    // (#16 & #17) NL parser rejects unquoted `to verify locally` as explicit -o and rejects unquoted `excluding locally`
    {
        let toks = |s: &str| -> Vec<String> { vec![s.to_string()] };
        let p16_bad =
            crate::nl::parse_natural_tokens(&toks("decompress report.sqz to verify locally"));
        if let Ok(args) = &p16_bad {
            assert!(
                !args.windows(2).any(|w| w[0] == "-o" && w[1] == "verify"),
                "unquoted 'to verify locally' must NOT become -o verify, got {:?}",
                args
            );
        }
        let p16_ok =
            crate::nl::parse_natural_tokens(&toks("decompress report.sqz to restored locally"))
                .unwrap();
        assert!(
            p16_ok
                .windows(2)
                .any(|w| w[0] == "-o" && w[1] == "restored"),
            "got {:?}",
            p16_ok
        );
        assert!(p16_ok.contains(&"--local".to_string()), "got {:?}", p16_ok);
        let p16_quoted =
            crate::nl::parse_natural_tokens(&toks("decompress report.sqz to \"verify\" locally"))
                .unwrap();
        assert!(
            p16_quoted
                .windows(2)
                .any(|w| w[0] == "-o" && w[1] == "verify"),
            "got {:?}",
            p16_quoted
        );
        assert!(
            p16_quoted.contains(&"--local".to_string()),
            "got {:?}",
            p16_quoted
        );

        assert!(
            crate::nl::parse_natural_tokens(&toks("pack ./data excluding locally")).is_err(),
            "unquoted 'excluding locally' must be rejected as incomplete exclusion"
        );
        let p17_quoted =
            crate::nl::parse_natural_tokens(&toks("pack ./data excluding \"locally\"")).unwrap();
        assert!(
            p17_quoted
                .windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "locally"),
            "got {:?}",
            p17_quoted
        );
    }
}

#[test]
fn test_pass20_audit_regressions() {
    use crate::codec::{CodecId, compress_block};
    #[cfg(unix)]
    use crate::container::PackedFileEntry;
    use crate::container::read_manifest;
    use crate::pool::{BudgetAcquireOutcome, ByteBudget};
    use crate::protocol::{SecurityMode, WireCodec, WorkerCaps};
    use crate::resource::{NodeSpec, ProbedNode};
    #[cfg(unix)]
    use crate::scheduler::StagedSingleFile;
    use crate::scheduler::{DecompressParams, ScheduleMode, run_decompress};
    #[cfg(unix)]
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    let dir = temp_test_dir("pass20_audit");

    // Helper to build a 1-frame Zstd Seekable archive with custom descriptor byte & optional checksum.
    let build_zst_seekable =
        |path: &Path, payload: &[u8], descriptor: u8, override_cksum: Option<u32>| {
            let frame = compress_block(CodecId::Zstd, 3, payload).unwrap();
            let has_ck = (descriptor & 0x80) != 0;
            let entry_sz: u32 = if has_ck { 12 } else { 8 };
            let skippable_payload_len: u32 = entry_sz + 9;
            let mut out = Vec::new();
            out.extend_from_slice(&frame);
            out.extend_from_slice(&0x184D2A5Eu32.to_le_bytes());
            out.extend_from_slice(&skippable_payload_len.to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            if has_ck {
                let ck = override_cksum.unwrap_or_else(|| {
                    (xxhash_rust::xxh64::xxh64(payload, 0) & 0xFFFF_FFFF) as u32
                });
                out.extend_from_slice(&ck.to_le_bytes());
            }
            out.extend_from_slice(&1u32.to_le_bytes());
            out.push(descriptor);
            out.extend_from_slice(&0x8F92EAB1u32.to_le_bytes());
            fs::write(path, &out).unwrap();
        };

    // (#1 & #2) Zstd Seekable descriptor reserved bits (6..2) rejected; unused bits (1..0) ignored;
    //           checksum flag (bit 7) validated against low 32 bits of XXH64!
    {
        let payload = b"crushgrid pass20 zstd seekable checksum test payload!".repeat(64);
        let zst_reserved = dir.join("reserved_desc.zst");
        build_zst_seekable(&zst_reserved, &payload, 0x04, None);
        assert!(
            read_manifest(&mut fs::File::open(&zst_reserved).unwrap()).is_err(),
            "Pass-20 #1: Zstd Seekable descriptor with reserved bit 2 MUST be rejected"
        );

        let zst_unused_ok = dir.join("unused_bits_ok.zst");
        build_zst_seekable(&zst_unused_ok, &payload, 0x03, None);
        let m_unused = read_manifest(&mut fs::File::open(&zst_unused_ok).unwrap()).unwrap();
        assert!(m_unused.zst_seek_checksums.is_none());

        let zst_ck_ok = dir.join("cksum_ok.zst");
        build_zst_seekable(&zst_ck_ok, &payload, 0x80, None);
        let m_ck = read_manifest(&mut fs::File::open(&zst_ck_ok).unwrap()).unwrap();
        assert_eq!(m_ck.zst_seek_checksums.as_ref().map(|v| v.len()), Some(1));
        let out_ok = dir.join("cksum_ok.bin");
        let local_nodes = vec![ProbedNode {
            spec: NodeSpec::parse("local:threads=1").unwrap(),
            caps: WorkerCaps {
                hostname: "local".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "Local".into(),
                total_threads: 1,
                max_threads: 1,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 0.0,
            probe_bw_mbps: 100_000.0,
            reachable: true,
            error: None,
        }];
        run_decompress(DecompressParams {
            input_path: &zst_ck_ok,
            output_path: &out_ok,
            allow_overwrite: true,
            verify: false,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: WireCodec::None,
            hedge: false,
            token: "p20-zst-ok",
            nodes: &local_nodes,
            quiet: true,
        })
        .expect("valid Zstd Seekable XXH64 checksum must decompress cleanly");
        assert_eq!(fs::read(&out_ok).unwrap(), payload);

        let zst_ck_bad = dir.join("cksum_bad.zst");
        let wrong_ck =
            ((xxhash_rust::xxh64::xxh64(&payload, 0) & 0xFFFF_FFFF) as u32) ^ 0xDEAD_BEEF;
        build_zst_seekable(&zst_ck_bad, &payload, 0x80, Some(wrong_ck));
        let out_bad = dir.join("cksum_bad.bin");
        let bad_res = run_decompress(DecompressParams {
            input_path: &zst_ck_bad,
            output_path: &out_bad,
            allow_overwrite: true,
            verify: false,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: WireCodec::None,
            hedge: false,
            token: "p20-zst-bad",
            nodes: &local_nodes,
            quiet: true,
        });
        assert!(
            bad_res.is_err(),
            "Pass-20 #2: mismatched Zstd Seekable XXH64 checksum MUST fail before publication"
        );
        assert!(
            !out_bad.exists(),
            "failed Zstd Seekable checksum MUST NOT publish output"
        );
    }

    // (#16) ByteBudget::acquire_until checks should_abort BEFORE granting uncontended memory
    {
        let budget = ByteBudget::new(1024 * 1024);
        let outcome = budget.acquire_until(1024, Instant::now() + Duration::from_secs(5), || true);
        assert!(
            matches!(outcome, BudgetAcquireOutcome::Aborted),
            "Pass-20 #16: acquire_until MUST return Aborted immediately when should_abort() is true"
        );
        assert_eq!(budget.used_bytes(), 0);
    }

    // (#17, #18, #20) NL parser regressions
    {
        let toks = |s: &str| -> Vec<String> { vec![s.to_string()] };

        let p17a =
            crate::nl::parse_natural_tokens(&toks("pack ./data excluding cache, output locally"))
                .unwrap();
        assert!(
            p17a.windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "cache"),
            "got {:?}",
            p17a
        );
        assert!(
            p17a.windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "output"),
            "got {:?}",
            p17a
        );
        assert!(p17a.contains(&"--local".to_string()), "got {:?}", p17a);
        assert!(
            !p17a.windows(2).any(|w| w[0] == "-o" && w[1] == "locally"),
            "got {:?}",
            p17a
        );

        let p17b = crate::nl::parse_natural_tokens(&toks(
            "pack ./data excluding cache, output to ./result.sqz",
        ))
        .unwrap();
        assert!(
            p17b.windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "cache"),
            "got {:?}",
            p17b
        );
        assert!(
            p17b.windows(2)
                .any(|w| w[0] == "-o" && w[1] == "./result.sqz"),
            "got {:?}",
            p17b
        );

        let existing_dir = dir.join("data");
        fs::create_dir_all(&existing_dir).unwrap();
        let p18 =
            crate::nl::parse_natural_tokens_in_dir(&toks("pack ./data \"inspect\""), &dir).unwrap();
        assert_eq!(
            p18.first().map(|s| s.as_str()),
            Some("pack"),
            "Pass-20 #18: got {:?}",
            p18
        );

        let p20a =
            crate::nl::parse_natural_tokens(&toks("extract backup.sqz to local locally")).unwrap();
        assert!(
            p20a.windows(2).any(|w| w[0] == "-o" && w[1] == "local"),
            "Pass-20 #20: got {:?}",
            p20a
        );
        assert!(
            p20a.contains(&"--local".to_string()),
            "Pass-20 #20: got {:?}",
            p20a
        );
        let p20b =
            crate::nl::parse_natural_tokens(&toks("extract backup.sqz to save space")).unwrap();
        assert!(
            !p20b.windows(2).any(|w| w[0] == "-o" && w[1] == "save"),
            "Pass-20 #20: got {:?}",
            p20b
        );
    }

    // (#5, #6, #11, #12, #13) Unix path/permission/parent-control/non-UTF-8 symlink regressions
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        // (#12) Raw terminal `/.` rejected even with allow_overwrite=true!
        let target_file = dir.join("result");
        fs::write(&target_file, b"keep-me").unwrap();
        let dot_path = PathBuf::from(format!("{}/.", target_file.display()));
        assert!(
            StagedSingleFile::create_for_test(&dot_path, true).is_err(),
            "Pass-20 #12: terminal /. path MUST be rejected"
        );
        assert_eq!(fs::read(&target_file).unwrap(), b"keep-me");

        // (#13) Single-file creation inside a mode `0300` (write+search, no read/list) directory succeeds on Linux!
        #[cfg(target_os = "linux")]
        {
            let dir0300 = dir.join("dir_0300");
            fs::create_dir_all(&dir0300).unwrap();
            fs::set_permissions(&dir0300, fs::Permissions::from_mode(0o300)).unwrap();
            let out0300 = dir0300.join("created.bin");
            let res0300 = (|| -> anyhow::Result<()> {
                let mut staged = StagedSingleFile::create_for_test(&out0300, false)?;
                staged.write_bytes_for_test(b"mode-0300-ok")?;
                staged.publish_with_after_sync_hook(None)
            })();
            let _ = fs::set_permissions(&dir0300, fs::Permissions::from_mode(0o700));
            res0300.expect(
                "Pass-20 #13: single-file output inside 0300 directory must succeed on Linux",
            );
            assert_eq!(fs::read(&out0300).unwrap(), b"mode-0300-ok");
        }

        // (#11) Parent directory rotated and recreated AFTER sync_all fails closed without publishing into renamed dir!
        {
            let live_dir = dir.join("live_dir");
            let rotated_dir = dir.join("rotated_dir");
            fs::create_dir_all(&live_dir).unwrap();
            let out_live = live_dir.join("result.bin");
            let mut staged = StagedSingleFile::create_for_test(&out_live, false).unwrap();
            staged.write_bytes_for_test(b"after-sync-rotate").unwrap();
            let rot_res = staged.publish_with_after_sync_hook(Some(&|_: &Path| {
                fs::rename(&live_dir, &rotated_dir).unwrap();
                fs::create_dir_all(&live_dir).unwrap();
            }));
            assert!(
                rot_res.is_err(),
                "Pass-20 #11: rotating output parent during sync_all MUST fail closed before publication"
            );
            assert!(
                !out_live.exists(),
                "must not publish into replacement directory"
            );
            assert!(
                !rotated_dir.join("result.bin").exists(),
                "must not publish into renamed original directory"
            );
        }

        // (#5) Uncontrolled existing `0777` destination refuses extraction BEFORE creating archive member directory `sub`!
        {
            let open_dest = dir.join("world_writable_dest");
            fs::create_dir_all(&open_dest).unwrap();
            fs::set_permissions(&open_dest, fs::Permissions::from_mode(0o777)).unwrap();
            let members = vec![
                PackedFileEntry {
                    rel_path: "sub".into(),
                    stream_offset: 0,
                    size: 0,
                    mtime_secs: 0,
                    is_dir: true,
                },
                PackedFileEntry {
                    rel_path: "root.txt".into(),
                    stream_offset: 0,
                    size: 4,
                    mtime_secs: 0,
                    is_dir: false,
                },
            ];
            let prep = crate::archiver::MultiFileUnpacker::prepare(&open_dest, &members, 4, true);
            let err_msg = format!("{:#}", prep.err().expect("Pass-20 #5 / Pass-21 #6: 0777 destination must refuse unpack even with allow_overwrite=true"));
            assert!(
                err_msg.contains("world-writable"),
                "Pass-21 #6: 0777 overwrite refusal MUST report world-writable diagnostic (got: {})",
                err_msg
            );
            assert!(
                !open_dest.join("sub").exists(),
                "Pass-20 #5: failed unpack into 0777 destination MUST NOT leave member dir 'sub' behind"
            );
            let _ = fs::set_permissions(&open_dest, fs::Permissions::from_mode(0o700));
        }

        // (#6) Non-UTF-8 symlink in pack source is skipped without failing pack, while non-UTF-8 regular file is rejected!
        {
            let src_sym = dir.join("pack_nonutf8_sym");
            fs::create_dir_all(&src_sym).unwrap();
            fs::write(src_sym.join("good.txt"), b"ok").unwrap();
            let bad_sym_name = OsStr::from_bytes(b"link_\xff_bad");
            if std::os::unix::fs::symlink(src_sym.join("good.txt"), src_sym.join(bad_sym_name))
                .is_ok()
            {
                let plan_ok = crate::archiver::build_pack_plan(&src_sym, &[], &[])
                    .expect("Pass-20 #6: non-UTF-8 symlink MUST be skipped cleanly during pack");
                assert_eq!(plan_ok.files.len(), 1);
                assert_eq!(plan_ok.files[0].rel_path, "good.txt");
            }

            let src_reg = dir.join("pack_nonutf8_reg");
            fs::create_dir_all(&src_reg).unwrap();
            let bad_reg_name = OsStr::from_bytes(b"file_\xff_bad.txt");
            if fs::write(src_reg.join(bad_reg_name), b"nope").is_ok() {
                assert!(
                    crate::archiver::build_pack_plan(&src_reg, &[], &[]).is_err(),
                    "Pass-20 #6: non-UTF-8 regular file selected for storage MUST still be rejected"
                );
            }
        }
    }
}

#[test]
fn test_pass21_audit_regressions() {
    let dir = temp_test_dir("pass21_regressions");

    // (#1) Retryable handshake transport error helper classifies resets/EOF/timeouts as retryable,
    //      while keeping authentication and protocol rejections terminal.
    {
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let err: anyhow::Error = std::io::Error::new(kind, "transient link drop").into();
            let wrapped = err.context("failed reading worker HelloServer");
            assert!(
                crate::protocol::is_handshake_retryable_transport_error(&wrapped),
                "Pass-21 #1: {:?} MUST be retryable within reconnect budget",
                kind
            );
        }
        assert!(!crate::protocol::is_handshake_retryable_transport_error(
            &anyhow::anyhow!("worker authentication failed (mismatched --token or MITM)")
        ));
        assert!(!crate::protocol::is_handshake_retryable_transport_error(
            &anyhow::anyhow!("unexpected HelloServer frame")
        ));
    }

    // (#2) Explicit overwrite of a write-only mode-0200 regular file succeeds on Unix without requiring O_RDONLY!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let src_in = dir.join("p21_in.bin");
        let dst_out = dir.join("p21_wo_out.sqz");
        fs::write(&src_in, vec![0x42u8; 32 * 1024]).unwrap();
        fs::write(&dst_out, b"old-write-only").unwrap();
        fs::set_permissions(&dst_out, fs::Permissions::from_mode(0o200)).unwrap();
        let local_only = crate::scheduler::probe_nodes(
            &[crate::resource::NodeSpec::parse("local:threads=2").unwrap()],
            "",
            SecurityMode::Aead,
        );
        let res = run_compress(CompressParams {
            input_path: &src_in,
            output_path: &dst_out,
            allow_overwrite: true,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: Preset::Fast,
            auto_codec: false,
            format: ContainerFormat::Sqz,
            block_size: Some(16 * 1024),
            mem_limit_bytes: 32 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: crate::protocol::WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &local_only,
            quiet: true,
        });
        let _ = fs::set_permissions(&dst_out, fs::Permissions::from_mode(0o600));
        res.expect("Pass-21 #2: Explicit overwrite of mode-0200 write-only file MUST succeed without requiring read permission");
    }

    // (#3) Pending response-start deadline NEVER shortens when an earlier heavy job completes!
    {
        let t0 = std::time::Instant::now();
        let t_fast_dispatch = t0 + std::time::Duration::from_secs(1);
        let t_heavy_done = t0 + std::time::Duration::from_secs(110);
        let prev_dl = t0 + std::time::Duration::from_secs(180);
        let fast_budget = std::time::Duration::from_secs(101);
        let next_dl = crate::scheduler::compute_monotonic_response_start_deadline(
            t_fast_dispatch,
            t_heavy_done,
            Some(prev_dl),
            fast_budget,
        );
        assert!(
            next_dl >= prev_dl && next_dl >= t_heavy_done + fast_budget,
            "Pass-21 #3: Fast job queued behind 110s heavy job MUST NOT time out immediately when heavy job completes"
        );
        let prev_dl2 = t0 + std::time::Duration::from_secs(240);
        let next_dl2 = crate::scheduler::compute_monotonic_response_start_deadline(
            t_fast_dispatch,
            t_heavy_done,
            Some(prev_dl2),
            fast_budget,
        );
        assert!(
            next_dl2 >= prev_dl2,
            "Pass-22 #10: Helper MUST NOT shorten a previous deadline (240s) that already exceeds the new lower bound (211s)"
        );
    }

    // (#4) Windows verbatim path formatting prefixes absolute drive/UNC paths (>260 chars) while leaving relative/verbatim unchanged
    {
        let long_drive = format!("C:\\{}", "a".repeat(280));
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(&long_drive),
            format!("\\\\?\\{}", long_drive)
        );
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(r"\\fileserver\share\dir\out.sqz"),
            r"\\?\UNC\fileserver\share\dir\out.sqz"
        );
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(r"\\?\C:\already\verbatim.sqz"),
            r"\\?\C:\already\verbatim.sqz"
        );
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(r"relative\out.sqz"),
            r"relative\out.sqz"
        );
    }

    // (#12-#18) NL parser regressions: bare `exclude` file, `open the archive backup` with file named `the`,
    //           `excluding cache, output into ./out.sqz`, `using 4x cpu`, `extract ... to restored and list files`,
    //           quoted `"-scratch"` exclusion, and `excluding cache, locally, into ./archive.sqz`!
    {
        let nl_dir = dir.join("nl_p21");
        fs::create_dir_all(&nl_dir).unwrap();
        fs::write(nl_dir.join("exclude"), b"file named exclude").unwrap();
        fs::write(nl_dir.join("the"), b"file named the").unwrap();
        fs::write(nl_dir.join("backup"), b"file named backup").unwrap();

        let ex_in =
            crate::nl::parse_natural_tokens_in_dir(&["compress exclude".into()], &nl_dir).unwrap();
        assert_eq!(ex_in, vec!["compress", "exclude"]);
        assert!(
            crate::nl::parse_natural_tokens_in_dir(&["pack ./data excluding".into()], &nl_dir)
                .is_err()
        );

        let open_res =
            crate::nl::parse_natural_tokens_in_dir(&["open the archive backup".into()], &nl_dir)
                .unwrap();
        assert_eq!(open_res, vec!["unpack", "backup"]);

        let out_ex = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, output into ./out.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            out_ex.windows(2).any(|w| w == ["-o", "./out.sqz"]),
            "got: {:?}",
            out_ex
        );
        assert!(
            out_ex.windows(2).any(|w| w == ["--exclude", "cache"]),
            "got: {:?}",
            out_ex
        );
        assert!(
            out_ex.windows(2).any(|w| w == ["--exclude", "output"]),
            "got: {:?}",
            out_ex
        );

        assert!(
            crate::nl::parse_natural_tokens_in_dir(&["pack ./data using 4x cpu".into()], &nl_dir)
                .is_err(),
            "Pass-21 #15: `using 4x cpu` MUST be rejected as malformed CPU count"
        );

        let ext_list = crate::nl::parse_natural_tokens_in_dir(
            &["extract backup.sqz to restored and list files".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(ext_list, vec!["unpack", "backup.sqz", "-o", "restored"]);

        let quoted_dash = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, \"-scratch\"".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            quoted_dash.windows(2).any(|w| w == ["--exclude", "cache"]),
            "got: {:?}",
            quoted_dash
        );
        assert!(
            quoted_dash.iter().any(|a| a == "--exclude=-scratch"),
            "Pass-21 #17: Quoted dash-prefixed exclusion MUST emit --exclude=-scratch (got: {:?})",
            quoted_dash
        );

        let loc_comma = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, locally, into ./archive.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            loc_comma.iter().any(|a| a == "--local"),
            "Pass-21 #18: got {:?}",
            loc_comma
        );
        assert!(
            loc_comma.windows(2).any(|w| w == ["-o", "./archive.sqz"]),
            "Pass-21 #18: got {:?}",
            loc_comma
        );
        assert!(
            !loc_comma.windows(2).any(|w| w == ["--exclude", "locally"]),
            "Pass-21 #18: got {:?}",
            loc_comma
        );

        let quoted_loc = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, \"locally\", into ./archive.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            quoted_loc.windows(2).any(|w| w == ["--exclude", "locally"]),
            "Pass-21 #18 quoted: got {:?}",
            quoted_loc
        );
        assert!(
            !quoted_loc.iter().any(|a| a == "--local"),
            "Pass-21 #18 quoted: got {:?}",
            quoted_loc
        );
    }

    // (#24) Third-party notices include aead 0.5.2 MIT notice
    {
        let mit = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/LICENSES/MIT-NOTICES.txt"
        ))
        .unwrap();
        let notices = fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/THIRD_PARTY_NOTICES.md"
        ))
        .unwrap();
        assert!(
            mit.contains("=== aead 0.5.2"),
            "Pass-21 #24: MIT-NOTICES.txt must include aead 0.5.2"
        );
        assert!(
            notices.contains("`aead`"),
            "Pass-21 #24: THIRD_PARTY_NOTICES.md must list aead"
        );
    }
}

#[test]
fn test_pass22_audit_regressions() {
    let dir = temp_test_dir("pass22_regressions");

    // (#2) MultiFileUnpacker removes newly created output parent ancestors on pre-publication failure
    //      only when empty and matching recorded identity; preserves ancestors containing unrelated files.
    {
        let new_parent = dir.join("p22_new_parent");
        let nested = new_parent.join("nested");
        let restore_dir = nested.join("restore");
        let entries = vec![crate::container::PackedFileEntry {
            rel_path: "hello.txt".into(),
            stream_offset: 0,
            size: 5,
            is_dir: false,
            mtime_secs: 0,
        }];
        {
            let unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&restore_dir, &entries, 5, true)
                    .unwrap();
            assert!(restore_dir.is_dir());
            assert!(nested.is_dir());
            assert!(new_parent.is_dir());
            // Drop without commit (simulates pre-publication decode/staging failure).
            drop(unpacker);
        }
        assert!(
            !restore_dir.exists(),
            "Pass-22 #2: created restore root must be cleaned up"
        );
        assert!(
            !nested.exists(),
            "Pass-22 #2: created intermediate ancestor must be cleaned up"
        );
        assert!(
            !new_parent.exists(),
            "Pass-22 #2: created top ancestor must be cleaned up"
        );

        // Non-empty ancestor must NOT be removed when an unrelated file appears before abort.
        let keep_parent = dir.join("p22_keep_parent");
        let keep_restore = keep_parent.join("restore");
        let keep_file = keep_parent.join("unrelated.txt");
        {
            let unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&keep_restore, &entries, 5, true)
                    .unwrap();
            fs::write(&keep_file, b"keep-me").unwrap();
            drop(unpacker);
        }
        assert!(
            !keep_restore.exists(),
            "Pass-22 #2: empty restore root must still be removed"
        );
        assert!(
            keep_parent.is_dir(),
            "Pass-22 #2: non-empty created ancestor must be preserved"
        );
        assert_eq!(fs::read(&keep_file).unwrap(), b"keep-me");
    }

    // (#3) Unix multi-file unpack with overwrite succeeds on write-only mode-0200 target and preserves 0200
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_dir = dir.join("p22_mode0200_multi");
        fs::create_dir_all(&out_dir).unwrap();
        let target = out_dir.join("secret.txt");
        fs::write(&target, b"old-secret").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o200)).unwrap();
        let entries = vec![crate::container::PackedFileEntry {
            rel_path: "secret.txt".into(),
            stream_offset: 0,
            size: 10,
            is_dir: false,
            mtime_secs: 0,
        }];
        let res: anyhow::Result<()> = (|| {
            let mut unpacker =
                crate::archiver::MultiFileUnpacker::prepare(&out_dir, &entries, 10, true)?;
            unpacker.write_slab(0, b"new-secret")?;
            unpacker.commit()?;
            Ok(())
        })();
        let mode_after = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
        res.expect("Pass-22 #3: multi-file overwrite of mode-0200 file must succeed without requiring O_RDONLY");
        assert_eq!(
            mode_after, 0o200,
            "Pass-22 #3: destination mode 0200 must be preserved"
        );
        assert_eq!(fs::read(&target).unwrap(), b"new-secret");
    }

    // (#4) Windows verbatim path formatting resolves dot-dot segments before prefixing `\\?\`
    {
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(r"C:\work\sub\..\out.sqz"),
            r"\\?\C:\work\out.sqz"
        );
        assert_eq!(
            crate::scheduler::format_win_verbatim_abs_path(r"\\server\share\a\b\..\c.sqz"),
            r"\\?\UNC\server\share\a\c.sqz"
        );
    }

    // (#5) validate_bzip3_stream rejects short header-only stream before decoder allocation when expected > 0,
    //      while still permitting empty header-only stream when expected == 0.
    {
        let mut header_only = Vec::new();
        header_only.extend_from_slice(b"BZ3v1");
        header_only.extend_from_slice(&(32u32 * 1024 * 1024).to_le_bytes());
        assert!(
            crate::codec::validate_bzip3_stream(&header_only, 4096).is_err(),
            "Pass-22 #5: header-only bzip3 stream must be rejected for nonempty expected_orig_len"
        );
        assert!(
            crate::codec::validate_bzip3_stream(&header_only, 0).is_ok(),
            "Pass-22 #5: header-only bzip3 stream must remain valid when expected_orig_len == 0"
        );
    }

    // (#11) Wire-wrapped decompression reserves Phase-1 wire expansion first so a 40 MiB job on a 64 MiB worker
    //       passes Phase-1 admission instead of failing by adding Phase-1 + Phase-2 output budgets together.
    {
        let worker_cap = 64usize * 1024 * 1024;
        let payload_len = 512usize * 1024;
        let orig_len = 40usize * 1024 * 1024;
        let max_stored_slab = 32usize * 1024 * 1024;
        let phase1 = crate::worker::compute_worker_wire_decompress_phase1_budget_bytes(
            Some(CodecId::Zstd),
            payload_len,
            orig_len,
            max_stored_slab,
        );
        assert!(
            phase1 <= worker_cap,
            "Pass-22 #11: Phase-1 wire-expansion budget ({}) must fit in 64 MiB worker cap ({})",
            phase1,
            worker_cap
        );
        assert!(
            phase1.saturating_add(orig_len) > worker_cap,
            "Pass-22 #11: combined Phase-1 ({}) + decoded output ({}) must exceed 64 MiB worker cap ({}) so the fixture genuinely separates phased from combined reservations",
            phase1,
            orig_len,
            worker_cap
        );
        // Oversized single-phase wire expansion (> 64 MiB) still fails hard ceiling!
        let oversized = crate::worker::compute_worker_wire_decompress_phase1_budget_bytes(
            Some(CodecId::Zstd),
            payload_len,
            80usize * 1024 * 1024,
            80usize * 1024 * 1024,
        );
        assert!(
            oversized > worker_cap,
            "Pass-22 #11: 80 MiB single-phase expansion ({}) must still exceed 64 MiB hard ceiling",
            oversized
        );
    }

    // (#13) Legacy unversioned config preserves embedded quotes in token, while v2 config rejects unescaped interior quotes
    {
        let legacy_path = dir.join("legacy_embedded_quote.conf");
        fs::write(&legacy_path, "token = \"alpha\"green42\"\nnode = local\n").unwrap();
        let legacy_cfg = load_cluster_file(&legacy_path).unwrap();
        assert_eq!(
            legacy_cfg.token.as_deref(),
            Some("alpha\"green42"),
            "Pass-22 #13: unversioned config must preserve embedded quotes in token"
        );

        let v2_path = dir.join("v2_embedded_quote.conf");
        fs::write(
            &v2_path,
            "# crushgrid-config-format: 2\ntoken = \"alpha\"green42\"\nnode = local\n",
        )
        .unwrap();
        let v2_err = load_cluster_file(&v2_path)
            .expect_err("Pass-22 #13: v2 config must keep rejecting unescaped interior quotes");
        assert!(
            format!("{:#}", v2_err).contains("unexpected trailing characters after closing quote"),
            "Pass-22 #13: expected trailing-characters quote error, got: {:#}",
            v2_err
        );
    }

    // (#14) Config output writer rejects trailing directory separator even with --force without replacing existing regular file
    {
        let fresh_file = dir.join("fresh");
        fs::write(&fresh_file, b"original-fresh-file").unwrap();
        let trailing_sep = dir.join("fresh").to_string_lossy().into_owned() + "/";
        let res = crate::resource::write_private_file_atomic(
            Path::new(&trailing_sep),
            b"config_version = 2\n",
            true,
        );
        assert!(
            res.is_err(),
            "Pass-22 #14: trailing separator config output path must be rejected"
        );
        assert_eq!(
            fs::read(&fresh_file).unwrap(),
            b"original-fresh-file",
            "Pass-22 #14: existing regular file 'fresh' must NOT be modified by rejected 'fresh/' with --force"
        );
        let ok_file = dir.join("fresh_ok");
        crate::resource::write_private_file_atomic(&ok_file, b"config_version = 2\n", false)
            .unwrap();
        assert_eq!(
            fs::read_to_string(&ok_file).unwrap(),
            "config_version = 2\n"
        );
    }

    // (#15, #16, #17, #18) NL parser regressions
    {
        let nl_dir = dir.join("p22_nl");
        fs::create_dir_all(nl_dir.join("data")).unwrap();

        // #15: Dash-prefixed exclusion accepted in separate-argument AND single-sentence form
        let sep_dash = crate::nl::parse_natural_tokens_in_dir(
            &[
                "pack".into(),
                "./data".into(),
                "excluding".into(),
                "-cache".into(),
            ],
            &nl_dir,
        )
        .unwrap();
        assert!(
            sep_dash.iter().any(|a| a == "--exclude=-cache"),
            "Pass-22 #15: separate-arg '-cache' must emit --exclude=-cache (got {:?})",
            sep_dash
        );
        assert!(
            crate::nl::parse_natural_tokens_in_dir(
                &[
                    "pack".into(),
                    "./data".into(),
                    "excluding".into(),
                    "locally".into()
                ],
                &nl_dir,
            )
            .is_err(),
            "Pass-22 #15: 'excluding locally' must still be rejected"
        );

        // #16: Extract destination preserved before `only local`, while purpose clauses stay rejected
        let ext_only_local = crate::nl::parse_natural_tokens_in_dir(
            &["extract backup.sqz to restored only local".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            ext_only_local,
            vec!["unpack", "backup.sqz", "-o", "restored", "--local"],
            "Pass-22 #16: 'to restored only local' must preserve -o restored"
        );
        let ext_verify = crate::nl::parse_natural_tokens_in_dir(
            &["extract backup.sqz to verify locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            !ext_verify.windows(2).any(|w| w[0] == "-o"),
            "Pass-22 #16: purpose clause 'to verify locally' must NOT set -o (got {:?})",
            ext_verify
        );

        // #17: Resource units recognized before semicolon
        let semi_cpu = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data using 50% CPU; locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            semi_cpu.windows(2).any(|w| w == ["--local-threads", "50%"]),
            "Pass-22 #17: '50% CPU;' must emit --local-threads 50% (got {:?})",
            semi_cpu
        );
        let semi_ram = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data using 2GiB RAM; locally".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            semi_ram.windows(2).any(|w| w == ["--mem-limit", "2GIB"]),
            "Pass-22 #17: '2GiB RAM;' must emit --mem-limit 2GIB (got {:?})",
            semi_ram
        );

        // #18: `excluding cache, output and logs` excludes all 3 without stealing `and` as `-o`
        let ex_and = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, output and logs".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            ex_and.windows(2).any(|w| w == ["--exclude", "cache"]),
            "got {:?}",
            ex_and
        );
        assert!(
            ex_and.windows(2).any(|w| w == ["--exclude", "output"]),
            "got {:?}",
            ex_and
        );
        assert!(
            ex_and.windows(2).any(|w| w == ["--exclude", "logs"]),
            "got {:?}",
            ex_and
        );
        assert!(
            !ex_and.windows(2).any(|w| w[0] == "-o"),
            "Pass-22 #18: must not emit -o and (got {:?})",
            ex_and
        );

        let ex_out_to = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache output to ./backup.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            ex_out_to.windows(2).any(|w| w == ["--exclude", "cache"]),
            "got {:?}",
            ex_out_to
        );
        assert!(
            ex_out_to.windows(2).any(|w| w == ["-o", "./backup.sqz"]),
            "got {:?}",
            ex_out_to
        );
    }
}

#[test]
fn test_pass23_audit_regressions() {
    let dir = temp_test_dir("pass23_audit");

    // (#1 & #3) Unix: (a) creating a brand-new extraction root under a write+search-only (0300) parent succeeds;
    // (b) overwrite rollback over a mode-0200 destination restores 0600 on the replacement so retrying commit succeeds.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        #[cfg(target_os = "linux")]
        {
            let payload = b"crushgrid-pass23-0300-parent";
            let entries = vec![crate::container::PackedFileEntry {
                rel_path: "hello.txt".into(),
                stream_offset: 0,
                size: payload.len() as u64,
                is_dir: false,
                mtime_secs: 0,
            }];
            let parent_0300 = dir.join("p23_parent_0300");
            fs::create_dir_all(&parent_0300).unwrap();
            fs::set_permissions(&parent_0300, fs::Permissions::from_mode(0o300)).unwrap();
            let new_root = parent_0300.join("restored_root");
            let unpack_res = (|| -> anyhow::Result<()> {
                let mut u = crate::archiver::MultiFileUnpacker::prepare(
                    &new_root,
                    &entries,
                    payload.len() as u64,
                    false,
                )?;
                u.write_slab(0, payload)?;
                u.commit()?;
                Ok(())
            })();
            fs::set_permissions(&parent_0300, fs::Permissions::from_mode(0o700)).unwrap();
            unpack_res
                .expect("Pass-23 #3: creating new extraction root under 0300 parent must succeed");
            assert_eq!(fs::read(new_root.join("hello.txt")).unwrap(), payload);
        }

        // #1: Overwrite rollback of mode-0200 file A when file B fails to publish, then retry commit succeeds
        let rb_dir = dir.join("p23_rollback_0200");
        fs::create_dir_all(&rb_dir).unwrap();
        let file_a = rb_dir.join("a.txt");
        let block_b = rb_dir.join("b.txt");
        fs::write(&file_a, b"old-a").unwrap();
        fs::set_permissions(&file_a, fs::Permissions::from_mode(0o200)).unwrap();
        let rb_entries = vec![
            crate::container::PackedFileEntry {
                rel_path: "a.txt".into(),
                stream_offset: 0,
                size: 5,
                is_dir: false,
                mtime_secs: 0,
            },
            crate::container::PackedFileEntry {
                rel_path: "b.txt".into(),
                stream_offset: 5,
                size: 5,
                is_dir: false,
                mtime_secs: 0,
            },
        ];
        let mut u_rb =
            crate::archiver::MultiFileUnpacker::prepare(&rb_dir, &rb_entries, 10, true).unwrap();
        u_rb.write_slab(0, b"new-anew-b").unwrap();
        // Inject failure at publish index 1 (AFTER a.txt is published over 0200) so real rollback runs!
        let first_commit = u_rb.commit_with_fail_on_publish_index(Some(1));
        assert!(
            first_commit.is_err(),
            "Pass-23 #1: commit must fail at publish index 1 after publishing a.txt"
        );
        // Original a.txt must be rolled back with mode 0200, and the staged replacement must be restored to 0600
        let a_mode_after_rb = fs::metadata(&file_a).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            a_mode_after_rb, 0o200,
            "Pass-23 #1: rolled-back original a.txt must keep 0200"
        );
        assert!(
            !block_b.exists(),
            "Pass-23 #1: b.txt must not be published when index 1 fails"
        );
        let staged_modes: Vec<u32> = fs::read_dir(&rb_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".cg_unpack_tmp_")
            })
            .map(|e| e.metadata().unwrap().permissions().mode() & 0o777)
            .collect();
        assert_eq!(
            staged_modes.len(),
            2,
            "Pass-23 #1: both staged files must still exist for retry"
        );
        assert!(
            staged_modes.iter().all(|&m| m == 0o600),
            "Pass-23 #1: rolled-back 0200 replacement must be restored to private 0600 (got {:?})",
            staged_modes
        );
        // Retry commit — must succeed (replacement inode was restored to 0600)!
        u_rb.commit()
            .expect("Pass-23 #1: retry commit after 0200 overwrite rollback must succeed");
        fs::set_permissions(&file_a, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&file_a).unwrap(), b"new-a");
        assert_eq!(fs::read(&block_b).unwrap(), b"new-b");
    }

    // (#4) Encoded output bound: Bzip3 multi-block worst-case bound covers 16 MiB split into 1 MiB blocks
    {
        let bzip3_16m = crate::codec::codec_compress_output_bound(CodecId::Bzip3, 16 * 1024 * 1024);
        let expected_min = bzip3::bound(16 * 1024 * 1024) + 16 * 64;
        assert!(
            bzip3_16m >= expected_min,
            "Pass-23 #4: Bzip3 16 MiB bound ({}) must cover 16 x 1 MiB blocks (>= {})",
            bzip3_16m,
            expected_min
        );
        // Compress incompressible pseudo-random 2 MiB with Bzip3 to exercise multi-block framing
        let mut rng_buf = vec![0u8; 2 * 1024 * 1024];
        let mut st: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in &mut rng_buf {
            st = st
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (st >> 56) as u8;
        }
        let enc = crate::codec::compress_block(CodecId::Bzip3, 3, &rng_buf)
            .expect("Pass-23 #4: incompressible 2 MiB Bzip3 slab must stay within codec_compress_output_bound");
        let dec = crate::codec::decompress_block(CodecId::Bzip3, &enc, rng_buf.len()).unwrap();
        assert_eq!(dec, rng_buf);
    }

    // (#8) Windows native UTF-16 verbatim path helper preserves isolated surrogates verbatim
    {
        let mut parent_w: Vec<u16> = r"C:\Users\Alice\dir\..\out\".encode_utf16().collect();
        let mut name_w: Vec<u16> = "bad_".encode_utf16().collect();
        name_w.push(0xD800); // isolated high surrogate
        name_w.extend(".sqz".encode_utf16());

        let pinned = crate::scheduler::build_win_pinned_dest_path_wide(&parent_w, &name_w);
        assert!(
            pinned.contains(&0xD800),
            "Pass-23 #8: isolated UTF-16 surrogate 0xD800 must be preserved verbatim (not replaced with U+FFFD)"
        );
        assert!(
            !pinned.contains(&0xFFFD),
            "Pass-23 #8: wide path helper must not emit U+FFFD replacement characters"
        );
        let mut expected: Vec<u16> = r"\\?\C:\Users\Alice\out\bad_".encode_utf16().collect();
        expected.push(0xD800);
        expected.extend(".sqz".encode_utf16());
        assert_eq!(pinned, expected);

        // UNC path with isolated surrogate in share tail
        parent_w = r"\\srv\share\a\..\b".encode_utf16().collect();
        let pinned_unc = crate::scheduler::build_win_pinned_dest_path_wide(&parent_w, &name_w);
        let mut expected_unc: Vec<u16> = r"\\?\UNC\srv\share\b\bad_".encode_utf16().collect();
        expected_unc.push(0xD800);
        expected_unc.extend(".sqz".encode_utf16());
        assert_eq!(pinned_unc, expected_unc);
    }

    // (#10, #11, #12, #13) NL parser & shell output formatter regressions
    {
        let nl_dir = dir.join("p23_nl");
        fs::create_dir_all(nl_dir.join("data")).unwrap();
        fs::write(nl_dir.join("report"), b"quarterly-data").unwrap();

        // #10: Quoted memory value inside explicit resource clause is reserved, not hijacked as input
        let quoted_ram = crate::nl::parse_natural_tokens_in_dir(
            &[r#"compress "report" using "2.5G" ram"#.into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            quoted_ram,
            vec!["compress", "report", "--mem-limit", "2.5G"],
            "Pass-23 #10: quoted '2.5G' inside 'using ... ram' must not hijack extensionless 'report'"
        );
        // Preserve bare quoted "2.5G" as input path when no resource clause applies
        let bare_25g =
            crate::nl::parse_natural_tokens_in_dir(&[r#"compress "2.5G""#.into()], &nl_dir)
                .unwrap();
        assert_eq!(
            bare_25g,
            vec!["compress", "2.5G"],
            "Pass-23 #10: bare quoted '2.5G' without resource clause must remain input path"
        );

        // #11: Leading-hyphen destination emits attached `--output=...` (pack & extract)
        let dash_pack = crate::nl::parse_natural_tokens_in_dir(
            &[r#"pack ./data into "-backup.sqz""#.into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            dash_pack.iter().any(|a| a == "--output=-backup.sqz"),
            "Pass-23 #11: leading-hyphen pack destination must use --output=-backup.sqz (got {:?})",
            dash_pack
        );
        assert!(
            !dash_pack.iter().any(|a| a == "-o"),
            "Pass-23 #11: leading-hyphen pack destination must not emit bare -o (got {:?})",
            dash_pack
        );
        let dash_extract = crate::nl::parse_natural_tokens_in_dir(
            &[r#"extract backup.sqz into "-restored""#.into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            dash_extract.iter().any(|a| a == "--output=-restored"),
            "Pass-23 #11: leading-hyphen extract destination must use --output=-restored (got {:?})",
            dash_extract
        );

        // #12: Leading-hyphen exclusions after `,` or `and` are preserved, while CLI flags still stop
        let comma_dash_ex = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, -private".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            comma_dash_ex
                .windows(2)
                .any(|w| w == ["--exclude", "cache"]),
            "Pass-23 #12: must keep first exclude (got {:?})",
            comma_dash_ex
        );
        assert!(
            comma_dash_ex.iter().any(|a| a == "--exclude=-private"),
            "Pass-23 #12: comma-continued '-private' must not be dropped (got {:?})",
            comma_dash_ex
        );
        let and_dash_ex = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache and -private".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            and_dash_ex.iter().any(|a| a == "--exclude=-private"),
            "Pass-23 #12: 'and -private' must emit --exclude=-private (got {:?})",
            and_dash_ex
        );
        let flag_stop = crate::nl::parse_natural_tokens_in_dir(
            &["pack ./data excluding cache, -o out.sqz".into()],
            &nl_dir,
        )
        .unwrap();
        assert!(
            flag_stop.windows(2).any(|w| w == ["-o", "out.sqz"]),
            "Pass-23 #12: real CLI flag -o must still stop exclusion list (got {:?})",
            flag_stop
        );
        assert!(
            !flag_stop.iter().any(|a| a == "--exclude=-o"),
            "Pass-23 #12: -o must not be consumed as exclusion (got {:?})",
            flag_stop
        );

        // #13: Shell output arg formatter handles embedded apostrophes and leading hyphens
        let fmt_quote = crate::nl::format_output_arg_for_shell(Path::new("team's"));
        #[cfg(not(windows))]
        assert_eq!(fmt_quote, "'--output=team'\\''s'");
        #[cfg(windows)]
        assert_eq!(fmt_quote, "'--output=team''s'");
        let fmt_dash = crate::nl::format_output_arg_for_shell(Path::new("-out.sqz"));
        assert_eq!(fmt_dash, "--output=-out.sqz");
    }

    // (#14) Legacy unversioned config preserves interior apostrophes in single-quoted tokens; v2 stays strict
    {
        let legacy_path = dir.join("legacy_apostrophe.conf");
        fs::write(&legacy_path, "token = 'alice's-secret-42'\n").unwrap();
        let legacy_cfg = crate::resource::load_cluster_file(&legacy_path)
            .expect("Pass-23 #14: legacy single-quoted token with interior apostrophe must parse");
        assert_eq!(legacy_cfg.token.as_deref(), Some("alice's-secret-42"));

        let v2_path = dir.join("v2_apostrophe.conf");
        fs::write(
            &v2_path,
            "# crushgrid-config-format: 2\ntoken = 'alice's-secret-42'\n",
        )
        .unwrap();
        assert!(
            crate::resource::load_cluster_file(&v2_path).is_err(),
            "Pass-23 #14: format v2 must still reject trailing characters after single quote"
        );
    }

    // (#17-#29) Script hardening checks (tune-linux.sh & tune-windows.ps1)
    {
        let linux_sh = fs::read_to_string("scripts/tune-linux.sh").unwrap();
        assert!(
            linux_sh.contains("\"$PYTHON3_BIN\" -I - "),
            "Pass-23 #23: python3 must run with -I"
        );
        assert!(
            linux_sh.contains("mkdir -p -m 700 \"$STATE_DIR\""),
            "Pass-23 #20: STATE_DIR created 0700"
        );
        assert!(
            linux_sh.contains("get_iface_usb_id"),
            "Pass-23 #17: stable USB serial identity"
        );
        assert!(
            linux_sh.contains("legacy_sysctl_uncovered"),
            "Pass-23 #18: legacy sysctl drop-in guard"
        );
        assert!(
            linux_sh.contains("is_legacy_global_nm_conf"),
            "Pass-23 #19: retire legacy global NM conf"
        );
        assert!(
            linux_sh.contains("REVERT_DONE_FILE"),
            "Pass-23 #21: separate completed-restore tracking"
        );
        assert!(
            !linux_sh.contains("[[ -d /etc/NetworkManager ]]"),
            "Pass-23 #22: leftover /etc/NetworkManager dir must not count as installed NM backend"
        );

        let win_ps1 = fs::read_to_string("scripts/tune-windows.ps1").unwrap();
        assert!(
            win_ps1.contains("tune-state.json.bak"),
            "Pass-23 #26: protected backup for File.Replace"
        );
        assert!(
            !win_ps1
                .contains("[System.IO.File]::Replace($tmpFile, $stateFile, [NullString]::Value)"),
            "Pass-23 #26: File.Replace must not pass null backup path"
        );
        assert!(
            win_ps1.contains("jumboNoop"),
            "Pass-23 #24: no-op jumbo tune tracked for clean revert"
        );
        assert!(
            win_ps1.contains("pendingCreate = $true"),
            "Pass-23 #25: pending firewall creation record"
        );
        assert!(
            win_ps1.contains("Test-FirewallRuleMatchesToken"),
            "Pass-23 #27: rule-instance token binding"
        );
        assert!(
            win_ps1.contains("$revertIncomplete"),
            "Pass-23 #28: nonzero exit when Wi-Fi restart pending"
        );
        assert!(
            win_ps1.contains("Get-NetAdapterAdvancedProperty -Name \"*\" -IncludeHidden -RegistryKeyword $RegistryKeyword -ErrorAction Stop"),
            "Pass-23 #29: provider failures must not be silently swallowed"
        );
    }
}

#[test]
fn test_pass24_audit_regressions() {
    use crate::pool::ByteBudget;
    use std::io::Write;
    use std::time::Duration;
    let dir = temp_test_dir("pass24");

    // (#1) MultiFileUnpacker::commit revalidates output root before publishing directory members
    {
        let orig_root = dir.join("unpack_root");
        let moved_root = dir.join("unpack_root_moved");
        let entries = vec![crate::container::PackedFileEntry {
            rel_path: "hello.txt".into(),
            stream_offset: 0,
            size: 5,
            is_dir: false,
            mtime_secs: 0,
        }];
        let mut unpacker =
            crate::archiver::MultiFileUnpacker::prepare(&orig_root, &entries, 5, false).unwrap();
        unpacker.write_slab(0, b"hello").unwrap();
        // On Unix, renaming an open directory succeeds, so commit() must detect the root identity change.
        // On Windows NTFS, the open staging handle inside orig_root prevents renaming orig_root at the OS layer.
        #[cfg(unix)]
        {
            fs::rename(&orig_root, &moved_root).unwrap();
            fs::create_dir(&orig_root).unwrap();
            let err = unpacker.commit().expect_err(
                "Pass-24 #1: commit must fail when output root is renamed/replaced before publication",
            );
            assert!(
                format!("{:#}", err).contains("changed identity"),
                "Pass-24 #1: unexpected root-revalidation error: {:#}",
                err
            );
            assert!(
                !orig_root.join("hello.txt").exists(),
                "Pass-24 #1: replacement root must not receive published files"
            );
            assert!(
                !moved_root.join("hello.txt").exists(),
                "Pass-24 #1: relocated original root must not receive published files"
            );
        }
        #[cfg(windows)]
        {
            assert!(
                fs::rename(&orig_root, &moved_root).is_err(),
                "Pass-24 #1: Windows must prevent renaming output root while staging handle is pinned"
            );
            unpacker.commit().unwrap();
            assert_eq!(fs::read(orig_root.join("hello.txt")).unwrap(), b"hello");
        }
    }

    // (#11 & #12) Frame I/O timeout scales with payload size and separates admission wait from body read
    {
        let base = Duration::from_secs(30);
        let t_small = crate::worker::frame_io_timeout_for_len(base, 4096);
        let t_large = crate::worker::frame_io_timeout_for_len(base, 136 * 1024 * 1024);
        assert!(t_small >= base && t_small < base + Duration::from_secs(1));
        assert!(
            t_large >= base + Duration::from_secs(136),
            "Pass-24 #12: 136 MiB frame timeout ({:?}) must scale with payload length at >= 1 MiB/s floor",
            t_large
        );

        // Live admission-vs-body-read separation: observe the worker parked on memory admission
        // before releasing `hold_guard`, then use the controlled I/O clock + probe timing hook to
        // prove body read gets a fresh deadline after admission (advancing 3.5s in admission +
        // 2.5s before body read = 6.0s > 5.0s base timeout without flaky sleeps)!
        let tok = "Pass24AdmitBodySepTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(256 * 1024);
        let hold_guard = mem_budget.try_acquire(220 * 1024).unwrap();
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 1,
            max_mem_bytes: 256 * 1024,
            max_frame_bytes: 256 * 1024,
            allow_auth_only: false,
        };
        let caps = crate::resource::local_worker_caps(Some(1), Some(256 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let mem_budget_srv = mem_budget.clone();
        let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
        let (body_ready_tx, body_ready_rx) = std::sync::mpsc::channel();
        let srv = thread::spawn(move || {
            struct ResetProbeHooks;
            impl Drop for ResetProbeHooks {
                fn drop(&mut self) {
                    crate::worker::set_test_probe_timing_hook(None);
                    crate::protocol::reset_test_io_clock();
                }
            }
            let _reset = ResetProbeHooks;
            crate::protocol::reset_test_io_clock();
            crate::worker::set_test_probe_timing_hook(Some(Box::new(move |stage| {
                match stage {
                    "after_admit_before_body_deadline" => {
                        // Simulate 3.5s spent blocked on memory admission before body_deadline is computed.
                        crate::protocol::advance_test_io_clock_ms(3_500);
                    }
                    "after_body_deadline_before_read" => {
                        let _ = admitted_tx.send(());
                        let _ = body_ready_rx.recv();
                        // Advance another 2.5s (total 6.0s > 5.0s base timeout since header arrival,
                        // but only 2.5s < 5.064s since admission completed).
                        crate::protocol::advance_test_io_clock_ms(2_500);
                    }
                    _ => {}
                }
            })));
            let (s, _) = listener.accept().unwrap();
            crate::worker::handle_connection_with_io_timeout(
                s,
                "admit-sep-peer",
                &cfg,
                &caps,
                pool,
                mem_budget_srv,
                Duration::from_secs(5),
            )
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut cipher, _) = client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 1).unwrap();
        let body_bytes = vec![0xABu8; 64 * 1024];
        let mut encrypted_frame = Vec::new();
        {
            let mut body_copy = body_bytes.clone();
            let hdr = FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 7,
                orig_len: body_copy.len() as u32,
                payload_len: body_copy.len() as u32,
                xxh3: xxhash_rust::xxh3::xxh3_64(&body_copy),
            };
            cipher
                .write_frame(&mut encrypted_frame, hdr, &mut body_copy)
                .unwrap();
        }
        // Write only the 32-byte header first and wait for observable proof that the worker
        // is blocked inside `mem_budget.acquire_until(...)` before dropping `hold_guard`.
        cli.write_all(&encrypted_frame[..32]).unwrap();
        cli.flush().unwrap();
        assert!(
            mem_budget.wait_until_waiting(1, Duration::from_secs(5)),
            "worker must enter memory-admission wait before hold_guard is released"
        );
        drop(hold_guard);
        admitted_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker must complete admission and arm fresh body_deadline");
        cli.write_all(&encrypted_frame[32..]).unwrap();
        cli.flush().unwrap();
        body_ready_tx.send(()).unwrap();
        let mut resp_buf = Vec::new();
        let resp_hdr = cipher
            .read_frame_into(&mut cli, &mut resp_buf, 256 * 1024)
            .unwrap();
        assert_eq!(resp_hdr.msg_type, MsgType::ProbeResp);
        assert_eq!(resp_buf, body_bytes);
        let mut empty = Vec::new();
        cipher
            .write_frame(
                &mut cli,
                FrameHeader {
                    msg_type: MsgType::Shutdown,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: 0,
                    payload_len: 0,
                    xxh3: 0,
                },
                &mut empty,
            )
            .unwrap();
        srv.join().unwrap().unwrap();
    }

    // (#13) Byte-preserving Unix shell formatter for non-UTF-8 `--output` paths
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let raw_path = Path::new(OsStr::from_bytes(b"/tmp/bad\xffa.sqz"));
        let formatted = crate::nl::format_output_arg_for_shell(raw_path);
        assert!(
            !formatted.contains('\u{FFFD}'),
            "Pass-24 #13: Unix output formatter must not replace non-UTF-8 bytes with U+FFFD (got {})",
            formatted
        );
        assert_eq!(
            formatted, "$'--output=/tmp/bad\\377a.sqz'",
            "Pass-24 #13: expected unambiguous 3-digit octal ANSI-C quoting"
        );
    }

    // (#14) Legacy unversioned config trims trailing apostrophes on unquoted values; v2 preserves them
    {
        let legacy_path = dir.join("legacy_trailing_apos.conf");
        fs::write(&legacy_path, "token = abcd1234'\n").unwrap();
        let legacy_cfg = load_cluster_file(&legacy_path).unwrap();
        assert_eq!(
            legacy_cfg.token.as_deref(),
            Some("abcd1234"),
            "Pass-24 #14: legacy unversioned config must trim trailing apostrophe on unquoted token"
        );
        let v2_path = dir.join("v2_trailing_apos.conf");
        fs::write(
            &v2_path,
            "# crushgrid-config-format: 2\ntoken = abcd1234'\n",
        )
        .unwrap();
        let v2_cfg = load_cluster_file(&v2_path).unwrap();
        assert_eq!(
            v2_cfg.token.as_deref(),
            Some("abcd1234'"),
            "Pass-24 #14: v2 config must keep strict unquoted token verbatim"
        );
    }

    // (#15 & #30) NL parser routes `archive ./report.txt` -> `pack` and rejects `to 2.5G ram` as output destination
    {
        let nl_dir = dir.join("p24_nl");
        fs::create_dir_all(&nl_dir).unwrap();
        fs::write(nl_dir.join("report.txt"), b"hello").unwrap();
        fs::write(nl_dir.join("report.bin"), b"binary").unwrap();

        let arc_file =
            crate::nl::parse_natural_tokens_in_dir(&["archive ./report.txt".into()], &nl_dir)
                .unwrap();
        assert_eq!(
            arc_file,
            vec!["pack", "./report.txt"],
            "Pass-24 #15: `archive` verb on existing regular file must emit `pack`"
        );
        let open_arc =
            crate::nl::parse_natural_tokens_in_dir(&["open archive ./bundle.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(
            open_arc,
            vec!["unpack", "./bundle.sqz"],
            "Pass-24 #15: noun phrase `open archive` must remain `unpack`"
        );

        let up_to_ram = crate::nl::parse_natural_tokens_in_dir(
            &["compress report.bin up to 2.5G ram".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            up_to_ram,
            vec!["compress", "report.bin", "--mem-limit", "2.5G"],
            "Pass-24 #30: `up to 2.5G ram` must set --mem-limit instead of -o 2.5G"
        );
        let into_25g = crate::nl::parse_natural_tokens_in_dir(
            &["compress report.bin into 2.5G".into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            into_25g,
            vec!["compress", "report.bin", "-o", "2.5G"],
            "Pass-24 #30: explicit `into 2.5G` must still set output destination"
        );
        let quoted_to_25g = crate::nl::parse_natural_tokens_in_dir(
            &[r#"extract bundle.sqz to "2.5G""#.into()],
            &nl_dir,
        )
        .unwrap();
        assert_eq!(
            quoted_to_25g,
            vec!["unpack", "bundle.sqz", "-o", "2.5G"],
            "Pass-24 #30: quoted `to \"2.5G\"` must still set output destination"
        );
    }

    // (#16 & #17) Benchmark scratch outputs bind to pinned scratch directory identity BEFORE staging
    {
        let input_path = dir.join("bench_in.bin");
        fs::write(&input_path, b"bench payload data").unwrap();
        let (scratch_dir, scratch_cleanup) =
            crate::resource::create_pinned_bench_scratch_dir(&dir.0, &input_path).unwrap();
        let scratch_id = scratch_cleanup.pinned_dir_id();
        let other_dir = dir.join("other_dir");
        fs::create_dir(&other_dir).unwrap();
        // Staging into a different directory while expecting scratch_id MUST fail before creating files!
        let bad_out = other_dir.join("local.sqz");
        let bad_res = crate::scheduler::StagedSingleFile::create_with_expected_parent(
            &bad_out,
            true,
            Some(scratch_id),
        );
        assert!(
            bad_res.is_err(),
            "Pass-24 #16: staging outside pinned scratch_id must be rejected before creating any files"
        );
        assert_eq!(
            fs::read_dir(&other_dir).unwrap().count(),
            0,
            "Pass-24 #16: rejected directory must not have any staging subdirs created"
        );
        // Staging inside the pinned scratch dir with matching scratch_id MUST succeed (and on Windows
        // must not fail with ERROR_SHARING_VIOLATION against BenchScratchCleanup's DELETE handle)!
        let good_out = scratch_dir.join("local.sqz");
        let staged = crate::scheduler::StagedSingleFile::create_with_expected_parent(
            &good_out,
            true,
            Some(scratch_id),
        )
        .expect("Pass-24 #16/#17: staging inside pinned scratch dir must succeed");
        drop(staged);
        drop(scratch_cleanup);
        assert!(
            !scratch_dir.exists(),
            "BenchScratchCleanup must remove scratch dir on drop"
        );
    }

    // (#18-#29) Script hardening checks & functional Linux awk/reconcile verification
    {
        let linux_sh = fs::read_to_string("scripts/tune-linux.sh").unwrap();
        assert!(
            linux_sh.contains("REVERT_INPROG_FILE"),
            "Pass-24 #22: durable in-progress revert marker"
        );
        assert!(
            linux_sh.contains("FILENAME == ENVIRON[\"DONE_PATH\"]"),
            "Pass-24 #25: file-identity awk match"
        );
        assert!(
            linux_sh.contains("MATCH_ID=\"$norm_ident\""),
            "Pass-24 #28: literal ENVIRON identity lookup"
        );
        assert!(
            linux_sh.contains("PENDING_LEGACY_SYSCTL_LINE"),
            "Pass-24 #26: persist reload completion before dependent restores"
        );
        assert!(
            linux_sh.contains("Preserving custom NetworkManager file"),
            "Pass-24 #20: preserve unrecognized NM legacy file in --revert"
        );
        assert!(
            linux_sh.contains("sysctl --system does not reset live kernel values"),
            "Pass-24 #18: warn against immediate reapply without reboot/reset"
        );

        #[cfg(target_os = "linux")]
        {
            // Functionally verify #25 (empty journal never deletes baselines) and #28 (literal \n in USB serial)
            // by sourcing and calling `scripts/tune-linux.sh`'s live reconciliation and identity helpers!
            use std::os::unix::fs::PermissionsExt;
            let state_dir = dir.join("tune_state_dir");
            fs::create_dir_all(&state_dir).unwrap();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let state_f = state_dir.join("tune-state.tsv");
            let empty_done = state_dir.join("revert-completed.tsv");
            let baseline_row = "mtu\teth0\t1500\tperm=aa:bb:cc:dd:ee:ff;usb=1234:5678:ab\\ncd\n";
            fs::write(&state_f, baseline_row).unwrap();
            fs::set_permissions(&state_f, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&empty_done, "").unwrap();
            fs::set_permissions(&empty_done, fs::Permissions::from_mode(0o600)).unwrap();

            let helper_cmd = r#"
                set -euo pipefail
                export CRUSHGRID_TUNE_LIB_ONLY=1
                        source scripts/tune-linux.sh
                STATE_DIR="$1"
                STATE_FILE="$2"
                REVERT_DONE_FILE="$3"
                reconcile_completed_revert_entries
                has_baseline_entry "mtu" "eth0" "perm=aa:bb:cc:dd:ee:ff;usb=1234:5678:ab\ncd"
                if has_baseline_entry "mtu" "eth0" "perm=aa:bb:cc:dd:ee:ff;usb=1234:5678:other"; then exit 1; fi
            "#;
            let status = std::process::Command::new("bash")
                .arg("-c")
                .arg(helper_cmd)
                .arg("--")
                .arg(&state_dir)
                .arg(&state_f)
                .arg(&empty_done)
                .status()
                .unwrap();
            assert!(
                status.success(),
                "Pass-24 #25/#28: live tune-linux.sh helpers must reconcile empty journal safely and match literal \\n in USB serial"
            );
            assert!(
                !empty_done.exists(),
                "Pass-24 #25: reconcile_completed_revert_entries must remove empty completion journal"
            );
            let kept = fs::read_to_string(&state_f).unwrap();
            assert_eq!(
                kept, baseline_row,
                "Pass-24 #25: empty completion journal must preserve baseline rows intact"
            );
        }

        let win_ps1 = fs::read_to_string("scripts/tune-windows.ps1").unwrap();
        assert!(
            win_ps1.contains("-Raw -Encoding UTF8 -ErrorAction Stop"),
            "Pass-24 #21: UTF-8 state file read"
        );
        assert!(
            win_ps1.contains("function Get-ExistingFirewallRule"),
            "Pass-24 #29: terminating firewall rule lookup"
        );
        assert!(
            win_ps1.contains("CmdletizationQuery_NotFound_*"),
            "Pass-24 #29: confirmed not-found check"
        );
        assert!(
            win_ps1.contains("$wifiDeclinedIncomplete"),
            "Pass-24 #24: declined Wi-Fi restore sets incomplete"
        );
        assert!(
            win_ps1.contains("retaining pending ownership token"),
            "Pass-24 #19: retain pending token if compensation fails"
        );
        let bak_del_pos = win_ps1
            .find("[System.IO.File]::Delete($stateBackupFile)")
            .expect("backup delete present");
        let pri_del_pos = win_ps1
            .find("[System.IO.File]::Delete($stateFile)")
            .expect("primary delete present");
        assert!(
            bak_del_pos < pri_del_pos,
            "Pass-24 #27: Write-TuneState empty cleanup must delete $stateBackupFile before $stateFile"
        );
    }
}

#[test]
fn test_pass25_major_regressions() {
    use crate::pool::ByteBudget;
    use crate::protocol::{
        FLAG_ADMISSION_ERR, FLAG_DECOMPRESS, FLAG_WIRE_ZSTD1, FrameHeader, MsgType, SecurityMode,
        client_handshake,
    };
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let dir = temp_test_dir("pass25_majors");

    // (#5) Wire-wrapped valid RFC 8878 multi-block Zstd slab whose stored length exceeds
    //      zstd_safe::compress_bound(orig_len) MUST expand & decompress cleanly on a worker!
    {
        // Build a valid RFC 8878 Zstd frame encoding 65536 zero bytes across 4096 x 16-byte Raw_Blocks:
        // stored size = 9 + 4096 * (3 + 16) = 77833 > zstd_safe::compress_bound(65536) = 65792!
        let orig_len = 64 * 1024usize;
        let mut stored_zstd = Vec::with_capacity(80 * 1024);
        stored_zstd.extend_from_slice(&0xFD2F_B528u32.to_le_bytes()); // Zstd magic
        stored_zstd.push(0xA0); // FHD: FCS_Flag=2 (4-byte FCS), Single_Segment=1
        stored_zstd.extend_from_slice(&(orig_len as u32).to_le_bytes());
        let blocks = orig_len / 16;
        for idx in 0..blocks {
            let last = u32::from(idx + 1 == blocks);
            let bh = (16u32 << 3) | last; // Block_Type=0 (Raw), Block_Size=16
            stored_zstd.extend_from_slice(&bh.to_le_bytes()[..3]);
            stored_zstd.extend_from_slice(&[0x42u8; 16]);
        }
        assert!(
            stored_zstd.len() > zstd_safe::compress_bound(orig_len),
            "Test fixture must exceed compress_bound(orig_len): {} vs {}",
            stored_zstd.len(),
            zstd_safe::compress_bound(orig_len)
        );
        // Sanity check local decompression succeeds
        let local_plain =
            crate::codec::decompress_block(CodecId::Zstd, &stored_zstd, orig_len).unwrap();
        assert_eq!(local_plain, vec![0x42u8; orig_len]);

        let wrapped = crate::codec::wire_shrink_zstd1(&stored_zstd).unwrap();
        assert!(wrapped.len() < stored_zstd.len());

        let tok = "pass25-wire-zstd-secret-token";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mem_budget = ByteBudget::new(8 * 1024 * 1024);
        let cfg = crate::worker::WorkerConfig {
            bind_addr: addr,
            token: tok.to_string(),
            max_threads: 1,
            max_mem_bytes: 8 * 1024 * 1024,
            max_frame_bytes: 256 * 1024,
            allow_auth_only: false,
        };
        let caps = crate::resource::local_worker_caps(Some(1), Some(8 * 1024 * 1024));
        let pool = std::sync::Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .unwrap(),
        );
        let mem_srv = mem_budget.clone();
        let srv = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            crate::worker::handle_connection_with_io_timeout(
                s,
                "pass25-wire-zstd-peer",
                &cfg,
                &caps,
                pool,
                mem_srv,
                Duration::from_secs(5),
            )
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut cipher, _) = client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 1).unwrap();
        let mut wire_body = wrapped;
        let hdr = FrameHeader {
            msg_type: MsgType::JobReq,
            codec: CodecId::Zstd as u8,
            level: 0,
            flags: FLAG_DECOMPRESS | FLAG_WIRE_ZSTD1,
            chunk_id: 42,
            orig_len: orig_len as u32,
            payload_len: wire_body.len() as u32,
            xxh3: xxhash_rust::xxh3::xxh3_64(&wire_body),
        };
        cipher.write_frame(&mut cli, hdr, &mut wire_body).unwrap();
        let mut resp_buf = Vec::new();
        let resp_hdr = cipher
            .read_frame_into(&mut cli, &mut resp_buf, 1024 * 1024)
            .unwrap();
        assert_eq!(
            resp_hdr.msg_type,
            MsgType::JobResp,
            "Pass-25 #5: Valid multi-block wire-wrapped Zstd slab MUST decompress cleanly (got {:?}: {})",
            resp_hdr.msg_type,
            String::from_utf8_lossy(&resp_buf)
        );
        assert_eq!(resp_buf, vec![0x42u8; orig_len]);

        // Negative control: wire-wrapped frame claiming stored length exceeding worker's hard memory limit
        // MUST return FLAG_ADMISSION_ERR (not generic error flags 0)!
        let mut fake_huge_zstd = Vec::new();
        fake_huge_zstd.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        fake_huge_zstd.push(0xA0); // 4-byte FCS
        fake_huge_zstd.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes()); // 16 MiB > 8 MiB worker limit
        fake_huge_zstd.extend_from_slice(&[0x01, 0x00, 0x00]); // empty last block
        let hdr_huge = FrameHeader {
            msg_type: MsgType::JobReq,
            codec: CodecId::Zstd as u8,
            level: 0,
            flags: FLAG_DECOMPRESS | FLAG_WIRE_ZSTD1,
            chunk_id: 43,
            orig_len: 64 * 1024,
            payload_len: fake_huge_zstd.len() as u32,
            xxh3: xxhash_rust::xxh3::xxh3_64(&fake_huge_zstd),
        };
        cipher
            .write_frame(&mut cli, hdr_huge, &mut fake_huge_zstd)
            .unwrap();
        resp_buf.clear();
        let err_hdr = cipher
            .read_frame_into(&mut cli, &mut resp_buf, 1024 * 1024)
            .unwrap();
        assert_eq!(err_hdr.msg_type, MsgType::Error);
        assert_ne!(
            err_hdr.flags & FLAG_ADMISSION_ERR,
            0,
            "Pass-25 #5 control: Wire-wrapped stored slab exceeding worker hard limit MUST set FLAG_ADMISSION_ERR"
        );

        let mut empty = Vec::new();
        cipher
            .write_frame(
                &mut cli,
                FrameHeader {
                    msg_type: MsgType::Shutdown,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: 0,
                    payload_len: 0,
                    xxh3: 0,
                },
                &mut empty,
            )
            .unwrap();
        srv.join().unwrap().unwrap();
    }

    // (#6) Legacy unversioned config preserves unmatched opening quote trimming while v2 stays strict
    {
        let leg = dir.join("legacy_unmatched.conf");
        fs::write(
            &leg,
            "node = local:threads=2\ntoken = \"StrongSharedSecret99\n",
        )
        .unwrap();
        let cfg = load_cluster_file(&leg).unwrap();
        assert_eq!(
            cfg.token.as_deref(),
            Some("StrongSharedSecret99"),
            "Pass-25 #6: Unversioned legacy config MUST apply original quote trimming to unmatched opening quote"
        );

        let v2_bad = dir.join("v2_unmatched.conf");
        fs::write(&v2_bad, "# crushgrid-config-format: 2\nnode = local:threads=2\ntoken = \"StrongSharedSecret99\n").unwrap();
        let err = format!("{:#}", load_cluster_file(&v2_bad).unwrap_err());
        assert!(
            err.contains("unterminated double-quoted value"),
            "Pass-25 #6 control: v2 must reject unterminated quote (got {})",
            err
        );
    }

    // (#9) NL exclusion list stops before unquoted `local only` (after `,` and `and`) while preserving quoted `"local"`
    {
        let args1 =
            crate::nl::parse_natural_tokens(&["pack ./data excluding cache, local only".into()])
                .unwrap();
        assert!(
            args1.contains(&"--local".to_string()),
            "Pass-25 #9: Must emit --local for `excluding cache, local only` (got {:?})",
            args1
        );
        assert!(
            !args1
                .windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "local"),
            "Pass-25 #9: Must NOT treat `local` in `local only` as --exclude (got {:?})",
            args1
        );

        let args2 =
            crate::nl::parse_natural_tokens(&["pack ./data excluding cache and local only".into()])
                .unwrap();
        assert!(
            args2.contains(&"--local".to_string()),
            "Pass-25 #9: Must emit --local after `and local only` (got {:?})",
            args2
        );
        assert!(
            !args2
                .windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "local"),
            "Pass-25 #9: Must NOT treat `local` after `and` as --exclude (got {:?})",
            args2
        );

        let args_quoted =
            crate::nl::parse_natural_tokens(&["pack ./data excluding cache, \"local\"".into()])
                .unwrap();
        assert!(
            args_quoted
                .windows(2)
                .any(|w| w[0] == "--exclude" && w[1] == "local"),
            "Pass-25 #9 control: Quoted \"local\" MUST remain a valid --exclude pattern (got {:?})",
            args_quoted
        );
    }

    // (#15, #16, #17) Windows tune-windows.ps1 post-confirmation firewall revalidation + -InputObject -Confirm:$false + isolated TCP rollback
    {
        let ps1 = fs::read_to_string("scripts/tune-windows.ps1").unwrap();
        assert!(
            ps1.contains("Remove-NetFirewallRule -InputObject $recheckedRule -Confirm:$false"),
            "Pass-25 #15/#16: Firewall removal MUST revalidate after confirmation and pass -InputObject + -Confirm:$false"
        );
        assert!(
            ps1.contains("Set-NetFirewallRule -InputObject $recheckedRule -Description $savedPrevDesc -Enabled False -Confirm:$false"),
            "Pass-25 #15: Pre-existing firewall disable restore MUST revalidate after confirmation and pass -InputObject"
        );
        assert!(
            ps1.contains("Failed restoring Windows TCP autotuninglevel=$prevAuto")
                && ps1.contains("$tcpRemaining.Remove(\"timestamps\")"),
            "Pass-25 #17: TCP rollback must catch Invoke-Netsh failures, persist completed settings individually, and continue remaining rollbacks"
        );
    }

    // (#19) Linux tune-linux.sh is_script_owned_nm_dropin removes ONLY script-owned NM drop-ins and preserves custom admin files
    #[cfg(target_os = "linux")]
    {
        let script_src = fs::read_to_string("scripts/tune-linux.sh").unwrap();
        let fn_start = script_src
            .find("is_script_owned_nm_dropin() {")
            .expect("is_script_owned_nm_dropin must exist in scripts/tune-linux.sh");
        let fn_end = script_src[fn_start..]
            .find("\n}\n")
            .map(|rel| fn_start + rel + 3)
            .expect("is_script_owned_nm_dropin closing brace");
        let fn_body = &script_src[fn_start..fn_end];

        let mac_ok = dir.join("99-squiz-wifi-powersave-mac-aabbccddeeff.conf");
        fs::write(
            &mac_ok,
            "[connection-crushgrid-wifi-aabbccddeeff]\nmatch-device=mac:aa:bb:cc:dd:ee:ff\nwifi.powersave = 2\n",
        )
        .unwrap();
        let if_ok = dir.join("99-squiz-wifi-powersave-wlan0.conf");
        fs::write(
            &if_ok,
            "[connection-crushgrid-wifi-wlan0]\nmatch-device=interface-name:wlan0\nwifi.powersave = 2\n",
        )
        .unwrap();
        let custom_admin = dir.join("99-squiz-wifi-powersave-site.conf");
        fs::write(
            &custom_admin,
            "[connection]\nwifi.powersave = 2\nipv4.dns = 1.1.1.1\n",
        )
        .unwrap();
        let sym_dropin = dir.join("99-squiz-wifi-powersave-sym.conf");
        std::os::unix::fs::symlink(&mac_ok, &sym_dropin).unwrap();

        let bash_test = format!(
            "set -euo pipefail\n{}\nis_script_owned_nm_dropin \"$1\"\nis_script_owned_nm_dropin \"$2\"\nif is_script_owned_nm_dropin \"$3\"; then exit 1; fi\nif is_script_owned_nm_dropin \"$4\"; then exit 1; fi\n",
            fn_body
        );
        let status = std::process::Command::new("bash")
            .arg("-c")
            .arg(&bash_test)
            .arg("--")
            .arg(&mac_ok)
            .arg(&if_ok)
            .arg(&custom_admin)
            .arg(&sym_dropin)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "Pass-25 #19: is_script_owned_nm_dropin must accept MAC/iface script drop-ins and reject custom admin files & symlinks"
        );
    }

    // (#7, #8, #10, #11) Pass-25 NL & PowerShell 5.1 trailing-backslash minor regressions
    {
        // #7: Long exclusion list with action-keyword items (`archive`) runs iteratively in linear time without stack overflow
        let mut long_excl = String::from("pack ./data excluding cache");
        for _ in 0..400 {
            long_excl.push_str(" and archive");
        }
        long_excl.push_str(" locally");
        let r7 = crate::nl::parse_natural_tokens(&[long_excl]).unwrap();
        assert!(r7.contains(&"--local".to_string()));
        let archive_excludes = r7
            .windows(2)
            .filter(|w| w[0] == "--exclude" && w[1] == "archive")
            .count();
        assert_eq!(
            archive_excludes, 400,
            "Pass-25 #7: iterative exclusion tail DP must classify all 400 `archive` items"
        );

        // #8: `up to "2GiB" ram` sets `--mem-limit` instead of `-o`, while `to "2GiB"` without resource clause keeps `-o 2GiB`
        let r8_mem =
            crate::nl::parse_natural_tokens(&[r#"extract backup.sqz up to "2GiB" ram"#.into()])
                .unwrap();
        assert_eq!(
            r8_mem,
            vec!["unpack", "backup.sqz", "--mem-limit", "2GIB"],
            "Pass-25 #8: `up to \"2GiB\" ram` must emit --mem-limit, not -o"
        );
        let r8_dest =
            crate::nl::parse_natural_tokens(&[r#"extract backup.sqz to "2GiB""#.into()]).unwrap();
        assert_eq!(
            r8_dest,
            vec!["unpack", "backup.sqz", "-o", "2GiB"],
            "Pass-25 #8: `to \"2GiB\"` without resource clause must remain -o"
        );

        // #10: `to restored at most 4 threads` keeps `-o restored` + `--local-threads 4`, while `to save space` rejects `-o`
        let r10 = crate::nl::parse_natural_tokens(&[
            "extract backup.sqz to restored at most 4 threads".into(),
        ])
        .unwrap();
        assert_eq!(
            r10,
            vec![
                "unpack",
                "backup.sqz",
                "-o",
                "restored",
                "--local-threads",
                "4"
            ],
            "Pass-25 #10: bare destination before `at most 4 threads` must be preserved"
        );
        let r10_reject =
            crate::nl::parse_natural_tokens(&["extract backup.sqz to save space".into()]).unwrap();
        assert!(!r10_reject.iter().any(|s| s == "-o"));

        // #11: Windows PowerShell 5.1 native argument round-trip for paths with spaces ending in `\`
        fn simulate_ps51_native_arg(ps_token: &str) -> String {
            let evaluated =
                if ps_token.starts_with('\'') && ps_token.ends_with('\'') && ps_token.len() >= 2 {
                    ps_token[1..ps_token.len() - 1].replace("''", "'")
                } else {
                    ps_token.to_string()
                };
            let cmdline = if evaluated.is_empty() || evaluated.chars().any(char::is_whitespace) {
                format!("\"{}\"", evaluated)
            } else {
                evaluated
            };
            // Parse single argument using Windows CommandLineToArgvW backslash/quote rules
            let mut out = String::new();
            let mut in_quotes = false;
            let mut bs = 0usize;
            for ch in cmdline.chars() {
                if ch == '\\' {
                    bs += 1;
                } else if ch == '"' {
                    for _ in 0..(bs / 2) {
                        out.push('\\');
                    }
                    if bs % 2 == 1 {
                        out.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                    bs = 0;
                } else {
                    for _ in 0..bs {
                        out.push('\\');
                    }
                    bs = 0;
                    out.push(ch);
                }
            }
            let _ = in_quotes;
            for _ in 0..bs {
                out.push('\\');
            }
            out
        }

        // Primary PowerShell 7.3+ formatter uses standard single-quoting without doubling trailing `\`
        let ps73_space_trail = crate::nl::format_powershell_arg(r"C:\Team Share\");
        assert_eq!(
            ps73_space_trail, r"'C:\Team Share\'",
            "PowerShell 7.3+ primary formatter must not double trailing backslash inside single quotes"
        );
        // Legacy PS 5.1 formatter remains separately available and preserves PS 5.1 CreateProcessW round-trip
        let ps_space_trail = crate::nl::format_powershell_ps51_arg(r"C:\Team Share\");
        assert_eq!(ps_space_trail, r"'C:\Team Share\\'");
        assert_eq!(
            simulate_ps51_native_arg(&ps_space_trail),
            r"C:\Team Share\",
            "Pass-25 #11: path with spaces ending in backslash must arrive unchanged on Windows PowerShell 5.1"
        );
        for sample in [
            r"C:\Team Share\",
            r"--output=C:\Team Share\",
            r"C:\O'Neil's Share\",
            r"C:\O'Neil\",
            r"C:\Simple\Path\",
            r#"C:\Quoted "Sub" Dir\"#,
        ] {
            let encoded = crate::nl::format_powershell_ps51_arg(sample);
            assert_eq!(
                simulate_ps51_native_arg(&encoded),
                sample,
                "Pass-25 #11: PS 5.1 round-trip failed for {:?} (encoded={})",
                sample,
                encoded
            );
        }
    }

    // (#12, #13, #14, #20, #21, #22, #23) Bundled notices, tune-windows.ps1, and tune-linux.sh minor regressions
    {
        let mit = fs::read_to_string("LICENSES/MIT-NOTICES.txt").unwrap();
        let third_party = fs::read_to_string("THIRD_PARTY_NOTICES.md").unwrap();
        assert_eq!(
            mit.matches("=== crypto-common 0.1.7 (MIT OR Apache-2.0) ===")
                .count(),
            1,
            "Pass-25 #22: LICENSES/MIT-NOTICES.txt must bundle exactly one crypto-common 0.1.7 notice"
        );
        assert!(
            third_party.contains("`crypto-common`"),
            "Pass-25 #22: THIRD_PARTY_NOTICES.md must list crypto-common"
        );

        let ps1 = fs::read_to_string("scripts/tune-windows.ps1").unwrap();
        assert!(
            ps1.contains("Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $existing")
                && ps1.contains("$appPermitsCrushGrid"),
            "Pass-25 #21: existing firewall rule scope check must verify application/service/interface/security filters"
        );
        assert!(
            ps1.contains("$wifiApplyRestartIncomplete")
                && ps1.contains(
                    "Windows tuning apply is incomplete: Wi-Fi adapter restart is still pending"
                ),
            "Pass-25 #12: declining Wi-Fi restart outside -WhatIf must preserve pendingRestart and report incomplete apply"
        );

        let sh = fs::read_to_string("scripts/tune-linux.sh").unwrap();
        let sym_pos = sh
            .find("if [[ -L \"$SYSCTL_CONF\" ]]; then")
            .expect("dangling symlink check");
        let exist_pos = sh[sym_pos..]
            .find("if [[ -e \"$SYSCTL_CONF\" ]]; then")
            .expect("existence check after -L");
        assert!(
            exist_pos > 0,
            "Pass-25 #13: -L check on SYSCTL_CONF must precede -e check"
        );
        assert!(
            sh.contains("has_baseline_entry \"pending_op\" \"legacy_sysctl_reload\""),
            "Pass-25 #23: apply path must refuse to capture baselines while legacy_sysctl_reload is pending"
        );
        assert!(
            sh.contains("class KernelNlError(Exception):")
                && sh.contains("sys.exit(3 if sent_set else 2)"),
            "Pass-25 #14: nl80211 helper must distinguish confirmed kernel rejection (2) from missing ACK (3)"
        );

        #[cfg(target_os = "linux")]
        {
            // #20: check_unresolved_inprogress_revert must keep marker when STATE_FILE is unreadable (grep exit 2)
            use std::os::unix::fs::PermissionsExt;
            let st_dir = dir.join("inprog_read_err");
            fs::create_dir_all(&st_dir).unwrap();
            fs::set_permissions(&st_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let st_file = st_dir.join("tune-state.tsv");
            let inprog_file = st_dir.join("revert-inprogress.tsv");
            fs::write(
                &st_file,
                "mtu\teth0\t1500\tperm=aa:bb:cc:dd:ee:ff;dev=pci\n",
            )
            .unwrap();
            fs::write(
                &inprog_file,
                "mtu\teth0\t1500\tperm=aa:bb:cc:dd:ee:ff;dev=pci\n",
            )
            .unwrap();
            // Mode 0200 (write-only, owner=self, no group/other bits): passes safe-path check if non-root, fails -r / grep read!
            fs::set_permissions(&st_file, fs::Permissions::from_mode(0o200)).unwrap();
            fs::set_permissions(&inprog_file, fs::Permissions::from_mode(0o600)).unwrap();
            if unsafe { libc::geteuid() } != 0 {
                let st20 = std::process::Command::new("bash")
                    .arg("-c")
                    .arg(
                        r#"
                        set -euo pipefail
                        export CRUSHGRID_TUNE_LIB_ONLY=1
                        source scripts/tune-linux.sh
                        STATE_DIR="$1"
                        STATE_FILE="$2"
                        REVERT_INPROG_FILE="$3"
                        if check_unresolved_inprogress_revert 2>/dev/null; then exit 1; fi
                    "#,
                    )
                    .arg("--")
                    .arg(&st_dir)
                    .arg(&st_file)
                    .arg(&inprog_file)
                    .status()
                    .unwrap();
                assert!(
                    st20.success(),
                    "Pass-25 #20: unreadable STATE_FILE must fail closed"
                );
                assert!(
                    inprog_file.exists(),
                    "Pass-25 #20: in-progress marker must NOT be cleared when STATE_FILE cannot be read"
                );
            }
            fs::set_permissions(&st_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

#[cfg(unix)]
#[test]
fn test_unix_staging_mode_0600_under_restrictive_umask_child_helper() {
    use std::os::unix::fs::PermissionsExt;
    let Some(target_dir) = std::env::var_os("CRUSHGRID_CHILD_UMASK_STAGE_CHECK") else {
        return;
    };
    let root = std::path::PathBuf::from(target_dir);
    fs::create_dir_all(&root).unwrap();
    // Restrictive umask 0477 masks out owner-read (0400) as well as group/other bits!
    unsafe {
        libc::umask(0o477);
    }
    let manifest = vec![crate::container::PackedFileEntry {
        rel_path: "secret.txt".into(),
        stream_offset: 0,
        size: 3,
        mtime_secs: 0,
        is_dir: false,
    }];
    let unpacker = crate::archiver::MultiFileUnpacker::prepare(&root, &manifest, 3, true).unwrap();
    unpacker.write_slab(0, b"NEW").unwrap();
    let mut found_staged = false;
    for entry in fs::read_dir(&root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(".cg_unpack_tmp_") {
            let mode = entry.metadata().unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                mode, 0o600,
                "staged file {:?} must have mode 0600 before commit even under umask 0477 (got {:o})",
                name, mode
            );
            found_staged = true;
        }
    }
    assert!(
        found_staged,
        "must inspect at least one uncommitted .cg_unpack_tmp_* staging file"
    );
}

#[test]
fn test_v120_hardening_regressions() {
    use crate::ScheduleMode;
    use crate::archiver::{MultiFileStreamReader, build_pack_plan};
    use crate::protocol::{
        FrameHeader, MsgType, SecurityMode, StreamCipher, WireCodec, compute_auth_only_xxh3,
        normalize_auth_only_xxh3, server_handshake,
    };
    use crate::resource::{NodeSpec, ProbedNode, local_worker_caps};
    use crate::scheduler::{
        BandwidthPacer, CompressParams, DecompressParams, run_compress, run_decompress,
        set_scheduler_frame_io_timeout_ms_for_test,
    };
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let dir = temp_test_dir("v120_hardening");

    // 1. MultiFileStreamReader::read_slab fails fast when a planned file shrinks instead of NUL-padding
    {
        let pack_root = dir.join("shrink_pack_src");
        fs::create_dir_all(&pack_root).unwrap();
        let file_a = pack_root.join("a.bin");
        let file_b = pack_root.join("b.bin");
        fs::write(&file_a, vec![0x11u8; 8192]).unwrap();
        fs::write(&file_b, vec![0x22u8; 8192]).unwrap();

        let plan = build_pack_plan(&pack_root, &[], &[]).unwrap();
        // Truncate b.bin after planning so 4096 bytes remain unread at EOF
        fs::write(&file_b, vec![0x22u8; 4096]).unwrap();

        let mut reader = MultiFileStreamReader::new(&plan);
        let mut slab = vec![0u8; 16384];
        let err = reader
            .read_slab(&mut slab)
            .expect_err("shrunk file during MultiFileStreamReader::read_slab must fail fast");
        let msg = format!("{:#}", err);
        assert!(
            msg.contains("shrank while archiving")
                && msg.contains("4096 bytes unread")
                && msg.contains("b.bin"),
            "unexpected shrink error message: {}",
            msg
        );
    }

    // 2. BandwidthPacer::pace sleeps in <= 25ms slices past old 1.0s cap and aborts promptly
    {
        // (a) Full pacing past 1.0s when not aborted (1100 B at 1024 B/s => ~1.074s > 1.0s)
        let mut pacer_full = BandwidthPacer::new(1024);
        let t0 = Instant::now();
        pacer_full.pace(1100, || false);
        let full_elapsed = t0.elapsed();
        assert!(
            full_elapsed >= Duration::from_millis(1040),
            "BandwidthPacer must enforce pacing beyond 1.0s cap, got {:?}",
            full_elapsed
        );

        // (b) Prompt abort in <= 25ms slices even when 10s of pacing remains
        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = abort.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(35));
            abort_bg.store(true, Ordering::Release);
        });
        let mut pacer_abort = BandwidthPacer::new(1024);
        let t_abort = Instant::now();
        let ready = pacer_abort.wait_until_ready(10 * 1024, || abort.load(Ordering::Acquire));
        let abort_elapsed = t_abort.elapsed();
        stopper.join().unwrap();
        assert!(!ready, "aborted wait_until_ready must return false");
        assert_eq!(
            pacer_abort.sent_bytes(),
            0,
            "aborted BandwidthPacer::wait_until_ready must NOT charge unsent bytes"
        );
        pacer_abort.commit(512);
        assert_eq!(pacer_abort.sent_bytes(), 512);
        assert!(
            abort_elapsed < Duration::from_millis(250),
            "BandwidthPacer abort must wake promptly on <= 25ms slices, got {:?}",
            abort_elapsed
        );
    }

    // 3. Coordinator post-header RX body deadline scales with payload_len
    {
        let prev_ms = set_scheduler_frame_io_timeout_ms_for_test(Some(120));
        struct RestoreTimeout(Option<u64>);
        impl Drop for RestoreTimeout {
            fn drop(&mut self) {
                set_scheduler_frame_io_timeout_ms_for_test(self.0);
            }
        }
        let _restore = RestoreTimeout(prev_ms);

        let tok = "V120ScaledRxBodyDeadlineTok!";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let caps = WorkerCaps {
            hostname: "scaled-rx-mock".into(),
            os_arch: "linux/x86_64".into(),
            cpu_brand: "TestCPU".into(),
            total_threads: 1,
            max_threads: 1,
            avail_mem_mb: 1024,
            max_mem_mb: 512,
        };
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (mut c, _, _, _) = server_handshake(&mut s, tok, true, &caps).unwrap();
            let mut rx_buf = Vec::new();
            let (hb, h) = c.read_frame_header(&mut s).unwrap();
            c.read_frame_body_into(&mut s, &hb, &h, &mut rx_buf, 16 * 1024 * 1024)
                .unwrap();
            let cid = CodecId::from_u8(h.codec).unwrap();
            let mut out =
                crate::codec::decompress_block(cid, &rx_buf, h.orig_len as usize).unwrap();
            assert_eq!(out.len(), 1024 * 1024);

            // Build wire frame in memory, send 32B header immediately, then stream the 1 MiB body
            // across ~220ms (> 120ms unscaled base timeout, << 120ms + 1000ms = 1120ms scaled deadline).
            let mut wire = Vec::new();
            let rh = FrameHeader {
                msg_type: MsgType::JobResp,
                codec: h.codec,
                level: h.level,
                flags: crate::protocol::FLAG_DECOMPRESS,
                chunk_id: h.chunk_id,
                orig_len: 50,
                payload_len: out.len() as u32,
                xxh3: 0,
            };
            c.write_frame(&mut wire, rh, &mut out).unwrap();
            s.write_all(&wire[..32]).unwrap();
            s.flush().unwrap();
            let body = &wire[32..];
            let step = body.len().div_ceil(4);
            for chunk in body.chunks(step.max(1)) {
                thread::sleep(Duration::from_millis(55));
                s.write_all(chunk).unwrap();
                s.flush().unwrap();
            }
            let mut end_buf = Vec::new();
            let _ = c.read_frame_into(&mut s, &mut end_buf, 1024);
        });

        let raw_src = dir.join("scaled_raw.bin");
        let sqz_arc = dir.join("scaled_raw.sqz");
        let restored = dir.join("scaled_restored.bin");
        let mut raw_data = vec![0u8; 1024 * 1024];
        for (i, b) in raw_data.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        fs::write(&raw_src, &raw_data).unwrap();
        let local_nodes = crate::scheduler::probe_nodes(
            &[NodeSpec::parse("local:threads=1").unwrap()],
            "",
            SecurityMode::Aead,
        );
        run_compress(CompressParams {
            input_path: &raw_src,
            output_path: &sqz_arc,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Lz4,
            level: 1,
            explicit_level: None,
            preset: crate::Preset::Fast,
            auto_codec: false,
            block_size: Some(1024 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::Aead,
            schedule: ScheduleMode::LocalOnly,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: "",
            nodes: &local_nodes,
            quiet: true,
        })
        .unwrap();

        let remote_only = vec![ProbedNode {
            spec: NodeSpec::parse(&format!("{}:threads=1,streams=1", addr)).unwrap(),
            caps: WorkerCaps {
                hostname: "scaled-rx-mock".into(),
                os_arch: "linux/x86_64".into(),
                cpu_brand: "TestCPU".into(),
                total_threads: 1,
                max_threads: 1,
                avail_mem_mb: 1024,
                max_mem_mb: 512,
            },
            rtt_ms: 1.0,
            probe_bw_mbps: 1000.0,
            reachable: true,
            error: None,
        }];
        run_decompress(DecompressParams {
            input_path: &sqz_arc,
            output_path: &restored,
            allow_overwrite: true,
            verify: true,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::AuthOnly,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            token: tok,
            nodes: &remote_only,
            quiet: true,
        })
        .expect("scaled coordinator RX body deadline must allow 220ms 1MiB transfer under 120ms base timeout");
        srv.join().unwrap();
        assert_eq!(fs::read(&restored).unwrap(), raw_data);
    }

    // 4. NL single-file `.sqz` (`SQZA` hdr[7] == 0) and legacy `.hsq` (`HSQZ`) emit `decompress`
    {
        let nl_dir = dir.join("nl_sqz_kind");
        fs::create_dir_all(&nl_dir).unwrap();
        let single_sqz = nl_dir.join("single.sqz");
        let legacy_hsq = nl_dir.join("legacy.sqz");
        let dir_sqz = nl_dir.join("folder.sqz");
        fs::write(&single_sqz, b"SQZA\x03\x00\x03\x00rest_of_header").unwrap();
        fs::write(&legacy_hsq, b"HSQZ\x01\x00\x03\x00rest_of_header").unwrap();
        fs::write(&dir_sqz, b"SQZA\x03\x00\x03\x01rest_of_header").unwrap();

        for phrase in [
            "extract single.sqz",
            "restore single.sqz",
            "unzip single.sqz",
            "open archive single.sqz",
        ] {
            let args = crate::nl::parse_natural_tokens_in_dir(&[phrase.into()], &nl_dir).unwrap();
            assert_eq!(
                args,
                vec!["decompress", "single.sqz"],
                "single-file SQZA (hdr[7]==0) must route `{}` to decompress",
                phrase
            );
        }
        let hsq_args =
            crate::nl::parse_natural_tokens_in_dir(&["extract legacy.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(hsq_args, vec!["decompress", "legacy.sqz"]);

        // Directory manifest `.sqz` (hdr[7] == 1), explicit `unpack`, and missing `.sqz` stay `unpack`
        let dir_args =
            crate::nl::parse_natural_tokens_in_dir(&["extract folder.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(dir_args, vec!["unpack", "folder.sqz"]);
        let explicit_unpack =
            crate::nl::parse_natural_tokens_in_dir(&["unpack single.sqz".into()], &nl_dir).unwrap();
        assert_eq!(explicit_unpack, vec!["unpack", "single.sqz"]);
        let missing_args =
            crate::nl::parse_natural_tokens_in_dir(&["extract missing.sqz".into()], &nl_dir)
                .unwrap();
        assert_eq!(missing_args, vec!["unpack", "missing.sqz"]);
    }

    // 5. AuthOnly non-zero XXH3 mapping (`0 -> 1`) and unconditional verification on non-empty payloads
    {
        // Exact 8-byte preimage with xxh3_64 == 0!
        let zero_xxh3_payload: [u8; 8] = [0x42, 0xd5, 0x68, 0xe1, 0x38, 0xd7, 0x27, 0xff];
        assert_eq!(
            xxhash_rust::xxh3::xxh3_64(&zero_xxh3_payload),
            0,
            "test vector must hash to exact 0 under xxh3_64"
        );
        assert_eq!(normalize_auth_only_xxh3(0), 1);
        assert_eq!(compute_auth_only_xxh3(&zero_xxh3_payload), 1);
        assert_eq!(compute_auth_only_xxh3(&[]), 0);

        let mut tx = StreamCipher::new([0x44; 32], SecurityMode::AuthOnly, 0, true);
        let mut rx = StreamCipher::new([0x44; 32], SecurityMode::AuthOnly, 0, false);

        // write_frame_slice maps 0 digest -> 1 and read_frame_into verifies it
        let mut wire = Vec::new();
        tx.write_frame_slice(
            &mut wire,
            FrameHeader {
                msg_type: MsgType::JobReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 9,
                orig_len: 8,
                payload_len: 8,
                xxh3: 0,
            },
            &zero_xxh3_payload,
        )
        .unwrap();
        let encoded_hdr = FrameHeader::decode(wire[..32].try_into().unwrap()).unwrap();
        assert_eq!(
            encoded_hdr.xxh3, 1,
            "AuthOnly zero-XXH3 payload must map header.xxh3 to 1"
        );
        let mut cur = std::io::Cursor::new(&wire);
        let mut out_buf = Vec::new();
        let read_hdr = rx.read_frame_into(&mut cur, &mut out_buf, 1024).unwrap();
        assert_eq!(read_hdr.xxh3, 1);
        assert_eq!(out_buf, zero_xxh3_payload);

        // Clearing header.xxh3 to 0 on a non-empty AuthOnly frame MUST fail unconditionally!
        let mut zeroed_hdr_wire = wire.clone();
        zeroed_hdr_wire[24..32].fill(0);
        let mut bad_cur = std::io::Cursor::new(&zeroed_hdr_wire);
        let zero_err = rx
            .read_frame_into(&mut bad_cur, &mut out_buf, 1024)
            .expect_err("non-empty AuthOnly frame with xxh3 == 0 must be rejected");
        assert!(format!("{:#}", zero_err).contains("xxh3 == 0"));

        // End-to-end AuthOnly remote compression + decompression of the exact zero-XXH3 slab!
        let tok = "V120ZeroXxh3AuthOnlyToken!";
        let (w_addr, w_stop, w_handle) =
            crate::worker::spawn_test_worker(tok.into(), 2, 64 * 1024 * 1024);
        let zero_src = dir.join("zero_xxh3.bin");
        let zero_sqz = dir.join("zero_xxh3.sqz");
        let zero_out = dir.join("zero_xxh3.restored");
        fs::write(&zero_src, zero_xxh3_payload).unwrap();
        let rem_nodes = crate::scheduler::probe_nodes(
            &[NodeSpec::parse(&format!("{}:threads=1,streams=1", w_addr)).unwrap()],
            tok,
            SecurityMode::AuthOnly,
        );
        assert!(rem_nodes[0].reachable);
        run_compress(CompressParams {
            input_path: &zero_src,
            output_path: &zero_sqz,
            allow_overwrite: true,
            format: ContainerFormat::Sqz,
            codec: CodecId::Zstd,
            level: 3,
            explicit_level: None,
            preset: crate::Preset::Fast,
            auto_codec: false,
            block_size: Some(64 * 1024),
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::AuthOnly,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            dedup: false,
            entropy_bypass: false,
            token: tok,
            nodes: &rem_nodes,
            quiet: true,
        })
        .expect("AuthOnly remote compress of zero-XXH3 payload must succeed");
        run_decompress(DecompressParams {
            input_path: &zero_sqz,
            output_path: &zero_out,
            allow_overwrite: true,
            verify: true,
            mem_limit_bytes: 64 * 1024 * 1024,
            security: SecurityMode::AuthOnly,
            schedule: ScheduleMode::ForceAll,
            wire_codec: WireCodec::None,
            hedge: false,
            token: tok,
            nodes: &rem_nodes,
            quiet: true,
        })
        .expect("AuthOnly remote decompress of zero-XXH3 payload must succeed");
        w_stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(w_addr);
        w_handle.join().unwrap();
        assert_eq!(fs::read(&zero_out).unwrap(), zero_xxh3_payload);
    }

    // 6. u32 MiB clamp above 4 PiB prevents wraparound to 0 / 64 MiB
    {
        let sys_total_mb = crate::resource::probe_local_system().total_mem_mb.max(256);
        let caps_max = local_worker_caps(Some(1), Some(usize::MAX));
        assert_eq!(
            caps_max.max_mem_mb, sys_total_mb,
            "usize::MAX memory cap must clamp to host total_mem_mb ({}) instead of wrapping u32",
            sys_total_mb
        );
        #[cfg(target_pointer_width = "64")]
        {
            let wrap_candidate = ((u32::MAX as usize) + 1) * 1024 * 1024; // Exactly 4 PiB -> 0 mod 2^32 MiB
            let caps_4pib = local_worker_caps(Some(1), Some(wrap_candidate));
            assert_eq!(
                caps_4pib.max_mem_mb, sys_total_mb,
                "4 PiB memory cap must saturate u32 MiB instead of wrapping to 0 -> 64 MiB"
            );
        }
    }

    // 7. Tuning scripts, release/CI workflows, Apache-2.0 license text, and HusX99 URLs
    {
        let linux_sh = fs::read_to_string("scripts/tune-linux.sh").unwrap();
        assert!(
            !linux_sh.contains("IW_BIN="),
            "unused IW_BIN must be removed from scripts/tune-linux.sh for ShellCheck SC2034"
        );
        assert!(
            linux_sh.contains("write_dropin_atomic \"$SYSCTL_CONF\"")
                && linux_sh.contains("write_dropin_atomic \"$MODULES_CONF\"")
                && linux_sh.contains("write_dropin_atomic \"$NM_IF_CONF\""),
            "SYSCTL_CONF, MODULES_CONF, and NM_IF_CONF must all publish atomically via write_dropin_atomic"
        );
        assert!(
            linux_sh.contains("elif [[ -e \"$MODULES_CONF\" || -L \"$MODULES_CONF\" ]]; then"),
            "stale MODULES_CONF removal must also clean up dangling symlinks (-L)"
        );

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let drop_dir = dir.join("atomic_dropins");
            fs::create_dir_all(&drop_dir).unwrap();
            let reg_conf = drop_dir.join("99-test.conf");
            let victim = drop_dir.join("victim.txt");
            fs::write(&victim, "DO_NOT_TOUCH\n").unwrap();
            let sym_conf = drop_dir.join("99-sym.conf");
            std::os::unix::fs::symlink(&victim, &sym_conf).unwrap();
            let dangling_sym = drop_dir.join("99-dangling.conf");
            std::os::unix::fs::symlink(drop_dir.join("missing_target"), &dangling_sym).unwrap();
            let nonreg_dir = drop_dir.join("99-dir.conf");
            fs::create_dir_all(&nonreg_dir).unwrap();

            let st = std::process::Command::new("bash")
                .arg("-c")
                .arg(
                    r#"
                    set -euo pipefail
                    export CRUSHGRID_TUNE_LIB_ONLY=1
                    source scripts/tune-linux.sh
                    umask 077
                    write_dropin_atomic "$1" "tcp_bbr" "sch_fq"
                    if write_dropin_atomic "$2" "bad" 2>/dev/null; then exit 1; fi
                    if write_dropin_atomic "$3" "bad" 2>/dev/null; then exit 1; fi
                    if write_dropin_atomic "$4" "bad" 2>/dev/null; then exit 1; fi
                "#,
                )
                .arg("--")
                .arg(&reg_conf)
                .arg(&sym_conf)
                .arg(&dangling_sym)
                .arg(&nonreg_dir)
                .status()
                .unwrap();
            assert!(
                st.success(),
                "write_dropin_atomic must write regular file and reject symlinks/dirs"
            );
            assert_eq!(fs::read_to_string(&reg_conf).unwrap(), "tcp_bbr\nsch_fq\n");
            let mode = fs::metadata(&reg_conf).unwrap().permissions().mode() & 0o7777;
            assert_eq!(
                mode, 0o644,
                "write_dropin_atomic must enforce 0644 even under umask 077"
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "DO_NOT_TOUCH\n");
            for entry in fs::read_dir(&drop_dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                assert!(
                    !name.contains(".tmp."),
                    "write_dropin_atomic must not leave temporary files behind: {}",
                    name
                );
            }
        }

        let win_ps1 = fs::read_to_string("scripts/tune-windows.ps1").unwrap();
        assert!(
            win_ps1.contains("Where-Object { $_.Name -ieq $AdapterName }")
                && !win_ps1.contains("Get-NetAdapter -Name $AdapterName"),
            "Get-SingleNetAdapter must avoid wildcard matching"
        );
        assert!(
            win_ps1.contains("-ExpectedGuid $wifiKey -RegistryKeyword $pair.Key -Optional"),
            "-Revert -Wifi must query per-keyword properties with -Optional"
        );
        assert!(
            win_ps1.contains("$null -ne $mimo.ValidRegistryValues"),
            "MIMOPowerSaveMode must guard $mimo.ValidRegistryValues against null/empty"
        );
        assert!(
            win_ps1.contains("$State.Remove(\"jumboReverted\")"),
            "Write-TuneState must clear redundant jumboReverted so tune-state.json is deleted after full revert"
        );
        assert!(
            win_ps1.contains("Unreverted $($unreqCategories -join '/') baseline(s) still remain"),
            "-Revert must emit Write-Warning when unrequested firewall/jumbo/wifi baselines remain"
        );

        let apache = fs::read_to_string("LICENSES/APACHE-2.0.txt").unwrap();
        assert!(apache.contains("Apache License") && apache.contains("Version 2.0, January 2004"));
        let notices = fs::read_to_string("THIRD_PARTY_NOTICES.md").unwrap();
        assert!(notices.contains("`bytesize` (`Apache-2.0`)"));
        assert!(
            notices
                .contains("`blake3` (`CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`)")
        );
        assert!(notices.contains("bczhc/bzip3-rs") && notices.contains("bzip3 = { path ="));

        for path in ["Cargo.toml", "README.md", "THIRD_PARTY_NOTICES.md"] {
            let content = fs::read_to_string(path).unwrap();
            assert!(
                !content.contains("HUSMUS9999") && content.contains("HusX99/crushgrid"),
                "{} must use HusX99/crushgrid URLs",
                path
            );
        }
        let rel_yml = fs::read_to_string(".github/workflows/release.yml").unwrap();
        assert!(
            rel_yml
                .lines()
                .any(|l| l.trim() == "artifact: crushgrid-windows-x86_64")
                && !rel_yml.contains("crushgrid-windows-x86_64.exe")
                && rel_yml.contains("debian:13-slim")
                && rel_yml.contains("SHA256SUMS.txt")
                && rel_yml.contains("cargo build --locked")
                && rel_yml.contains("cargo vendor --locked"),
            "release.yml must fix Windows artifact name, Debian 13 smoke, --locked flags, and SHA256SUMS.txt"
        );
        let ci_yml = fs::read_to_string(".github/workflows/ci.yml").unwrap();
        assert!(
            ci_yml.contains("macos-15")
                && ci_yml.contains("windows-2025")
                && ci_yml.contains("ParseFile")
                && ci_yml.contains("PSScriptAnalyzer")
                && ci_yml.contains("cargo clippy --locked --all-targets -- -D warnings"),
            "CI must include macos-15, windows-2025, PowerShell parser/PSScriptAnalyzer checks, and --locked clippy"
        );

        // 8. CodeRabbit pass polish regressions:
        //    (a) Worker wire-wrapped decompression outer-first admission + optional response-shrink fallback
        {
            let tok = "V120WorkerOuterAdmitAndOptRespShrink!";
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let w_addr = listener.local_addr().unwrap();
            let hard_mem_bytes = 8 * 1024 * 1024; // Exact 8 MiB hard worker ByteBudget
            let cfg = crate::worker::WorkerConfig {
                bind_addr: w_addr,
                token: tok.to_string(),
                max_threads: 1,
                max_mem_bytes: hard_mem_bytes,
                max_frame_bytes: crate::protocol::DEFAULT_MAX_FRAME_BYTES,
                allow_auth_only: true,
            };
            let mut caps = local_worker_caps(Some(1), Some(hard_mem_bytes));
            caps.max_mem_mb = 8;
            let pool = Arc::new(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(1)
                    .build()
                    .unwrap(),
            );
            let mem_budget = crate::pool::ByteBudget::new(hard_mem_bytes);
            let w_handle = thread::spawn(move || {
                let (s, peer) = listener.accept().unwrap();
                crate::worker::handle_connection_with_io_timeout(
                    s,
                    &peer.to_string(),
                    &cfg,
                    &caps,
                    pool,
                    mem_budget,
                    crate::worker::DEFAULT_WORKER_FRAME_IO_TIMEOUT,
                )
            });

            // Build a 5.5 MiB deterministic payload whose LZ4 slab is ~2.1 MiB and Zstd1 wire wrapper
            // is ~2.0 MiB:
            // - Old upfront Phase-1: 2.0 MiB + compress_bound(5.5 MiB) (~7.52 MiB) > 8 MiB (REJECTED!)
            // - With FLAG_ALLOW_RESP_ZSTD1: Phase-2 with shrink (~15 MiB) > 8 MiB, WITHOUT shrink: 2.1 + 5.5 = 7.6 MiB <= 8 MiB!
            let orig_len = 5632 * 1024; // 5.5 MiB
            let mut raw = vec![0u8; orig_len];
            let mut st_rng: u64 = 0x9E37_79B9_7F4A_7C15;
            for b in &mut raw[..2150 * 1024] {
                st_rng ^= st_rng << 13;
                st_rng ^= st_rng >> 7;
                st_rng ^= st_rng << 17;
                *b = (st_rng & 0xFF) as u8;
            }
            for (i, b) in raw[2150 * 1024..].iter_mut().enumerate() {
                *b = ((i / 64) & 0xFF) as u8;
            }
            let inner_slab = crate::codec::compress_block(CodecId::Lz4, 1, &raw).unwrap();
            let mut wire_wrapped = crate::codec::wire_shrink_zstd1(&inner_slab).unwrap();
            assert!(
                wire_wrapped.len()
                    + crate::codec::codec_compress_output_bound(CodecId::Lz4, orig_len)
                    > hard_mem_bytes,
                "fixture must exceed 8 MiB under old upfront compress_bound(orig_len) formula"
            );
            assert!(
                inner_slab.len() + orig_len <= hard_mem_bytes,
                "fixture plain Phase-2 budget ({}) must fit within 8 MiB worker limit",
                inner_slab.len() + orig_len
            );

            let mut cli = std::net::TcpStream::connect(w_addr).unwrap();
            let (mut cipher, _) =
                crate::protocol::client_handshake(&mut cli, tok, SecurityMode::Aead, 0, 1, 8)
                    .unwrap();
            cipher
                .write_frame(
                    &mut cli,
                    FrameHeader {
                        msg_type: MsgType::JobReq,
                        codec: CodecId::Lz4 as u8,
                        level: 1,
                        flags: crate::protocol::FLAG_DECOMPRESS
                            | crate::protocol::FLAG_WIRE_ZSTD1
                            | crate::protocol::FLAG_ALLOW_RESP_ZSTD1
                            | crate::protocol::FLAG_ALLOW_RESP_LZ4,
                        chunk_id: 77,
                        orig_len: orig_len as u32,
                        payload_len: wire_wrapped.len() as u32,
                        xxh3: 0,
                    },
                    &mut wire_wrapped,
                )
                .unwrap();
            let mut resp_body = Vec::new();
            let resp_hdr = cipher
                .read_frame_into(&mut cli, &mut resp_body, 16 * 1024 * 1024)
                .unwrap();
            assert_eq!(
                resp_hdr.msg_type,
                MsgType::JobResp,
                "worker must clear optional response-shrink flags and accept outer-first wire decompress (got {:?}: {})",
                resp_hdr.msg_type,
                String::from_utf8_lossy(&resp_body)
            );
            assert_eq!(
                resp_hdr.flags
                    & (crate::protocol::FLAG_WIRE_ZSTD1 | crate::protocol::FLAG_WIRE_LZ4),
                0,
                "worker must send plain uncompressed response after clearing optional shrink flags"
            );
            assert_eq!(resp_body, raw);
            let _ = cipher.write_frame(
                &mut cli,
                FrameHeader {
                    msg_type: MsgType::Shutdown,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: 0,
                    orig_len: 0,
                    payload_len: 0,
                    xxh3: 0,
                },
                &mut [],
            );
            drop(cli);
            w_handle.join().unwrap().unwrap();
        }

        //    (b) write_private_file_atomic rejects trailing `/.` and `/..`
        {
            let dot_dir = dir.join("cfg_dot_dir");
            fs::create_dir_all(&dot_dir).unwrap();
            for suffix in ["", "/.", "/.."] {
                let p = if suffix.is_empty() {
                    Path::new(".")
                } else {
                    Path::new("")
                };
                let _ = p;
                let cand = format!("{}{}", dot_dir.display(), suffix);
                if !suffix.is_empty() {
                    let err = crate::resource::write_private_file_atomic(
                        Path::new(&cand),
                        b"token = \"StrongSecretToken99\"\n",
                        true,
                    )
                    .expect_err("trailing /. or /.. must be rejected as directory path");
                    assert!(format!("{:#}", err).contains("dot component"));
                }
            }
            assert!(
                crate::resource::write_private_file_atomic(Path::new("."), b"x", true).is_err()
            );
        }

        //    (c) NL rejects unquoted bare CLI options after `-o` / `--output`, while allowing quoted `-foo` and `--output=-foo`
        {
            let nl_sub = dir.join("nl_opt_guard");
            fs::create_dir_all(nl_sub.join("data")).unwrap();
            for bad in [
                "pack ./data -o --local",
                "pack ./data --output --local",
                "pack ./data into --local",
            ] {
                assert!(
                    crate::nl::parse_natural_tokens_in_dir(&[bad.into()], &nl_sub).is_err(),
                    "unquoted CLI option after output cue must fail: `{}`",
                    bad
                );
            }
            let quoted_o = crate::nl::parse_natural_tokens_in_dir(
                &[r#"pack ./data -o "-foo.sqz" locally"#.into()],
                &nl_sub,
            )
            .unwrap();
            assert!(
                quoted_o.iter().any(|a| a == "--output=-foo.sqz")
                    && quoted_o.iter().any(|a| a == "--local"),
                "quoted dash filename after -o must succeed: {:?}",
                quoted_o
            );
            let attached_o = crate::nl::parse_natural_tokens_in_dir(
                &["pack ./data --output=-foo.sqz locally".into()],
                &nl_sub,
            )
            .unwrap();
            assert!(
                attached_o.iter().any(|a| a == "--output=-foo.sqz")
                    && attached_o.iter().any(|a| a == "--local"),
                "--output=-foo.sqz must succeed: {:?}",
                attached_o
            );
        }

        //    (d) Linux is_script_owned_iface_nm_dropin + publish-before-delete order, Windows polish, and CLUSTER_SETUP.md
        #[cfg(target_os = "linux")]
        {
            let nm_dir = dir.join("nm_iface_ownership");
            fs::create_dir_all(&nm_dir).unwrap();
            let valid_wlan0 = nm_dir.join("99-squiz-wifi-powersave-wlan0.conf");
            fs::write(
                &valid_wlan0,
                "[connection-crushgrid-wifi-wlan0]\nmatch-device=interface-name:wlan0\nwifi.powersave = 2\n",
            )
            .unwrap();
            let customized_wlan0 = nm_dir.join("99-squiz-wifi-powersave-custom.conf");
            fs::write(
                &customized_wlan0,
                "[connection-crushgrid-wifi-wlan0]\nmatch-device=interface-name:wlan0\nwifi.powersave = 2\nipv4.dns = 9.9.9.9\n",
            )
            .unwrap();
            let st_nm = std::process::Command::new("bash")
                .arg("-c")
                .arg(
                    r#"
                    set -euo pipefail
                    export CRUSHGRID_TUNE_LIB_ONLY=1
                    source scripts/tune-linux.sh
                    is_script_owned_iface_nm_dropin "$1" "wlan0"
                    if is_script_owned_iface_nm_dropin "$1" "wlan1"; then exit 1; fi
                    if is_script_owned_iface_nm_dropin "$2" "wlan0"; then exit 1; fi
                "#,
                )
                .arg("--")
                .arg(&valid_wlan0)
                .arg(&customized_wlan0)
                .status()
                .unwrap();
            assert!(
                st_nm.success(),
                "is_script_owned_iface_nm_dropin must enforce full content + exact iface"
            );
        }
        let nm_write_pos = linux_sh
            .find("write_dropin_atomic \"$NM_IF_CONF\"")
            .expect("NM_IF_CONF atomic write");
        let legacy_if_rm_pos = linux_sh
            .find("rm -f \"$legacy_if_conf\"")
            .expect("legacy_if_conf removal");
        assert!(
            nm_write_pos < legacy_if_rm_pos,
            "NM_IF_CONF must be published BEFORE deleting legacy interface/global drop-ins"
        );
        assert!(
            win_ps1.contains("$persistedTcp[\"timestamps\"]")
                && win_ps1.contains("-Package Any")
                && win_ps1.contains("-InterfaceAlias Any")
                && win_ps1.contains("$jumboDeclinedIncomplete")
                && win_ps1.contains("$tcpDeclinedIncomplete")
                && win_ps1.contains("$firewallDeclinedIncomplete"),
            "tune-windows.ps1 must persist TCP per-key, reset Package/InterfaceAlias filters, and track declined -Revert confirmations"
        );
        let cluster_doc = fs::read_to_string("docs/CLUSTER_SETUP.md").unwrap();
        assert!(
            cluster_doc.contains("\"SquizWorker\"")
                && cluster_doc.contains("\"SquizArchiveWorker\""),
            "docs/CLUSTER_SETUP.md must stop/disable both SquizWorker and SquizArchiveWorker"
        );
    }
}

#[test]
fn ci_cd_and_lockstep_contract_regressions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read_rel = |rel: &str| {
        fs::read_to_string(root.join(rel))
            .unwrap()
            .replace("\r\n", "\n")
    };

    fn indent_of(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }

    fn extract_job(yaml: &str, job_id: &str) -> String {
        let lines: Vec<&str> = yaml.lines().collect();
        let header = format!("  {job_id}:");
        let start = lines
            .iter()
            .position(|&l| l == header)
            .unwrap_or_else(|| panic!("Missing job '{job_id}'"));
        let mut end = lines.len();
        for (idx, line) in lines.iter().enumerate().skip(start + 1) {
            let is_sibling_job = line.starts_with("  ")
                && !line.starts_with("   ")
                && line.trim_end().ends_with(':');
            let is_top_level = !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#');
            if is_sibling_job || is_top_level {
                end = idx;
                break;
            }
        }
        let body = lines[start + 1..end].join("\n");
        assert!(body.len() > 50, "Job '{job_id}' body unexpectedly empty");
        body
    }

    fn extract_on_header(yaml: &str) -> String {
        let lines: Vec<&str> = yaml.lines().collect();
        let start = lines
            .iter()
            .position(|&l| l == "on:")
            .expect("Workflow must contain top-level on: block");
        let mut end = lines.len();
        for (idx, line) in lines.iter().enumerate().skip(start + 1) {
            if !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#') {
                end = idx;
                break;
            }
        }
        lines[start + 1..end].join("\n")
    }

    fn extract_steps_using(section: &str, action_prefix: &str) -> Vec<String> {
        let lines: Vec<&str> = section.lines().collect();
        let mut steps = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let Some(rest) = trimmed
                .strip_prefix("- uses:")
                .or_else(|| trimmed.strip_prefix("uses:"))
            else {
                continue;
            };
            let action_ref = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '\'' || c == '"');
            if !action_ref.starts_with(action_prefix) {
                continue;
            }
            let ind = indent_of(line);
            let step_indent = if trimmed.starts_with("- uses:") {
                ind
            } else {
                ind.saturating_sub(2)
            };
            let mut end = lines.len();
            for (j, next) in lines.iter().enumerate().skip(idx + 1) {
                let nt = next.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    continue;
                }
                if indent_of(next) <= step_indent {
                    end = j;
                    break;
                }
            }
            steps.push(lines[idx..end].join("\n"));
        }
        steps
    }

    let wf_dir = root.join(".github/workflows");
    let mut workflows: Vec<std::path::PathBuf> = fs::read_dir(&wf_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| matches!(p.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")))
        .collect();
    workflows.sort();
    assert!(
        workflows.len() >= 3,
        "Expected at least ci.yml, security.yml, release.yml"
    );

    for wf_path in &workflows {
        let wf = wf_path.file_name().unwrap().to_string_lossy();
        let text = fs::read_to_string(wf_path).unwrap().replace("\r\n", "\n");
        assert!(
            text.contains("permissions:\n  contents: read"),
            "{wf} must declare least-privilege top-level permissions"
        );
        assert!(
            !text.contains("write-all"),
            "{wf} must never grant write-all permissions"
        );
        assert!(
            text.lines().any(|l| l == "concurrency:"),
            "{wf} must declare a concurrency block"
        );

        let lines: Vec<&str> = text.lines().collect();
        let mut in_run_block = false;
        let mut run_indent = 0usize;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let ind = indent_of(line);

            if in_run_block {
                if !trimmed.is_empty() && ind <= run_indent {
                    in_run_block = false;
                } else {
                    assert!(
                        !line.contains("${{ github.event.")
                            && !line.contains("${{ github.head_ref"),
                        "{wf}:{} must not interpolate untrusted GitHub context directly inside run:",
                        idx + 1
                    );
                }
            }

            if !in_run_block {
                if let Some(rest) = trimmed
                    .strip_prefix("- run:")
                    .or_else(|| trimmed.strip_prefix("run:"))
                {
                    let rhs = rest.trim();
                    if rhs.starts_with('|') || rhs.starts_with('>') {
                        in_run_block = true;
                        run_indent = if trimmed.starts_with("- run:") {
                            ind + 2
                        } else {
                            ind
                        };
                    } else {
                        assert!(
                            !rhs.contains("${{ github.event.")
                                && !rhs.contains("${{ github.head_ref"),
                            "{wf}:{} must not interpolate untrusted GitHub context directly inside run:",
                            idx + 1
                        );
                    }
                }

                if let Some(rest) = trimmed
                    .strip_prefix("- uses:")
                    .or_else(|| trimmed.strip_prefix("uses:"))
                {
                    let action_ref = rest
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c| c == '\'' || c == '"');
                    let sha = action_ref.rsplit_once('@').map(|(_, s)| s).unwrap_or("");
                    assert!(
                        sha.len() == 40
                            && sha
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                        "{wf}:{} must pin action to a 40-char lowercase commit SHA: {action_ref}",
                        idx + 1
                    );
                    if action_ref.starts_with("actions/checkout@") {
                        let step_indent = if trimmed.starts_with("- uses:") {
                            ind
                        } else {
                            ind.saturating_sub(2)
                        };
                        let mut found = false;
                        for next in lines.iter().skip(idx + 1) {
                            let nt = next.trim();
                            if nt.is_empty() || nt.starts_with('#') {
                                continue;
                            }
                            if indent_of(next) <= step_indent {
                                break;
                            }
                            if nt == "persist-credentials: false"
                                || nt.starts_with("persist-credentials: false ")
                            {
                                found = true;
                                break;
                            }
                        }
                        assert!(
                            found,
                            "{wf}:{} actions/checkout must set persist-credentials: false within its own step",
                            idx + 1
                        );
                    }
                }

                if trimmed.starts_with("if:") || trimmed.starts_with("- if:") {
                    let if_col = if trimmed.starts_with("- if:") {
                        ind + 2
                    } else {
                        ind
                    };
                    let mut expr = String::from(trimmed);
                    for next in lines.iter().skip(idx + 1) {
                        let nt = next.trim();
                        if nt.is_empty() || nt.starts_with('#') {
                            continue;
                        }
                        if indent_of(next) <= if_col {
                            break;
                        }
                        expr.push('\n');
                        expr.push_str(nt);
                    }
                    assert!(
                        !expr.contains("secrets."),
                        "{wf}:{} must never reference secrets.* inside if:",
                        idx + 1
                    );
                }
            }

            let lower = trimmed.to_ascii_lowercase();
            assert!(
                !lower.contains("python3")
                    && !lower.contains("pip install")
                    && !lower.contains("actions/setup-python"),
                "{wf}:{} must not depend on Python tooling",
                idx + 1
            );
        }
    }

    let ci = read_rel(".github/workflows/ci.yml");
    let ci_on = extract_on_header(&ci);
    assert!(
        !ci_on.lines().any(|l| l.trim().starts_with("tags:")),
        "ci.yml must not trigger on release tags"
    );
    assert!(
        ci.contains("CARGO_PROFILE_DEV_DEBUG: line-tables-only")
            && ci.contains("Toolchains/XcodeDefault.xctoolchain/usr/lib")
            && ci.contains("/Library/Developer/CommandLineTools/usr/lib"),
        "ci.yml must use line-tables-only dev debug info and probe Xcode/CLT libclang before brew"
    );

    let rel = read_rel(".github/workflows/release.yml");
    assert!(
        extract_job(&rel, "preflight").contains("Cargo.toml"),
        "release.yml must enforce preflight SemVer check"
    );
    let oci = extract_job(&rel, "publish-oci");
    assert!(
        oci.lines().any(|l| l.trim() == "needs: [release]")
            && !oci.contains("--skip-db-update")
            && !oci.contains("TRIVY_SKIP_DB_UPDATE")
            && !oci.contains("offline-scan"),
        "publish-oci must depend strictly on release and keep live Trivy DB updates"
    );
    let attest_pos = oci
        .find("actions/attest-build-provenance@")
        .expect("publish-oci must invoke actions/attest-build-provenance");
    let promote_pos = oci
        .find("docker buildx imagetools create")
        .expect("publish-oci must promote tags via docker buildx imagetools create");
    assert!(
        attest_pos < promote_pos
            && oci[attest_pos..promote_pos]
                .contains("subject-digest: ${{ steps.stage-oci.outputs.digest }}"),
        "publish-oci must attest the staged OCI index digest BEFORE promoting tags"
    );
    let trivy_steps = extract_steps_using(&oci, "aquasecurity/trivy-action@");
    assert_eq!(
        trivy_steps.len(),
        2,
        "publish-oci must run exactly two Trivy image scans (amd64 + arm64)"
    );
    assert!(
        trivy_steps[0].contains("steps.digests.outputs.amd64")
            && trivy_steps[1].contains("steps.digests.outputs.arm64"),
        "publish-oci Trivy scans must cover both amd64 and arm64 digests"
    );
    for step in &trivy_steps {
        assert!(
            step.contains("exit-code: '1'")
                && step.contains("severity: 'CRITICAL'")
                && step.contains("cache-dir: '${{ runner.temp }}/trivy-cache'"),
            "Each OCI Trivy scan must enforce exit-code: '1', CRITICAL severity, and shared cache-dir"
        );
    }
    assert!(
        !trivy_steps[0].contains("skip-setup-trivy: 'true'")
            && !trivy_steps[0].contains("cache: 'false'")
            && trivy_steps[1].contains("cache: 'false'")
            && trivy_steps[1].contains("skip-setup-trivy: 'true'"),
        "Trivy Scan 1 must set up Trivy & DB cache; Scan 2 must reuse both"
    );

    for job_id in ["build-linux-musl", "build-linux-gnu", "build-desktop"] {
        let section = extract_job(&rel, job_id);
        assert!(
            section.contains("cargo build --locked --release"),
            "{job_id} must run cargo build --locked --release"
        );
        assert!(
            !section.contains("CARGO_PROFILE_RELEASE_LTO")
                && !section.contains("CARGO_PROFILE_RELEASE_CODEGEN_UNITS"),
            "{job_id} must preserve full Cargo.toml LTO for shipped release binaries"
        );
    }
    assert!(
        extract_job(&rel, "build-desktop").contains("Toolchains/XcodeDefault.xctoolchain/usr/lib"),
        "build-desktop must probe XcodeDefault.xctoolchain libclang before brew"
    );

    assert!(
        !Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(".circleci")
            .exists(),
        ".circleci directory must remain removed (single-provider GitHub Actions CI)"
    );
    for job_id in ["lint-and-test", "macos-check", "windows-check"] {
        let job = extract_job(&ci, job_id);
        assert!(
            job.contains("CARGO_INCREMENTAL: \"0\"") && job.contains("timeout-minutes:"),
            "ci.yml job {job_id} must set CARGO_INCREMENTAL=0 and timeout-minutes"
        );
    }

    // Lockstep version parity across package manifests, Dockerfiles, badge, and CHANGELOG.
    let ver = env!("CARGO_PKG_VERSION");
    assert!(
        read_rel("Dockerfile").contains(&format!("ARG VERSION=\"{ver}\"")),
        "Dockerfile VERSION drift"
    );
    assert!(
        read_rel("packaging/Dockerfile.oci").contains(&format!("ARG VERSION=\"{ver}\"")),
        "packaging/Dockerfile.oci VERSION drift"
    );
    for removed in [
        "flake.nix",
        "cluster.conf.example",
        "deny.toml",
        "renovate.json",
    ] {
        assert!(
            !Path::new(env!("CARGO_MANIFEST_DIR")).join(removed).exists(),
            "{removed} must remain removed from repository root"
        );
    }
    for kept in [".github/deny.toml", ".github/renovate.json"] {
        assert!(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(kept).exists(),
            "{kept} must exist"
        );
    }
    assert!(
        read_rel(".github/workflows/security.yml")
            .contains("arguments: --locked --config .github/deny.toml"),
        "security.yml must pass --locked --config .github/deny.toml to cargo-deny-action"
    );
    let sec = read_rel(".github/workflows/security.yml");
    assert!(
        sec.contains("Enforce HIGH,CRITICAL gate from single-pass SARIF")
            && sec.contains("defaultConfiguration.level"),
        "security.yml must enforce HIGH,CRITICAL Trivy SARIF gate with error-level fallback"
    );
    assert!(
        !read_rel(".github/renovate.json").contains("CircleCI"),
        ".github/renovate.json must not contain stale CircleCI references"
    );
    for job_id in [
        "preflight",
        "validate",
        "build-linux-musl",
        "build-linux-gnu",
        "build-desktop",
        "package-linux",
        "release",
        "publish-oci",
        "sync-taps",
        "publish-aur",
        "publish-winget",
        "publish-crates",
    ] {
        assert!(
            extract_job(&rel, job_id).contains("timeout-minutes:"),
            "release.yml job {job_id} must set timeout-minutes"
        );
    }
    assert!(
        read_rel("packaging/homebrew/crushgrid.rb").contains(&format!("version \"{ver}\"")),
        "packaging/homebrew/crushgrid.rb version drift"
    );
    assert!(
        read_rel("packaging/scoop/crushgrid.json").contains(&format!("\"version\": \"{ver}\""))
            && read_rel("packaging/scoop/crushgrid.json").contains(&format!("/v{ver}/")),
        "packaging/scoop/crushgrid.json version drift"
    );
    assert!(
        read_rel("packaging/aur/PKGBUILD").contains(&format!("pkgver={ver}")),
        "packaging/aur/PKGBUILD version drift"
    );
    assert!(
        read_rel("assets/badges/version.svg").contains(ver),
        "assets/badges/version.svg version drift"
    );
    assert!(
        read_rel("CHANGELOG.md").contains(&format!("## [{ver}] - ")),
        "CHANGELOG.md missing section for {ver}"
    );

    // Modular Agent Skills (agentskills.io), live clap CLI flag parity, and README one-command install contract.
    let expected_skills = ["crushgrid", "crushgrid-cluster"];
    let skills_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
    let mut actual_skills: Vec<String> = fs::read_dir(&skills_root)
        .expect("read skills/ directory")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    actual_skills.sort();
    let mut expected_sorted: Vec<String> = expected_skills.iter().map(|s| s.to_string()).collect();
    expected_sorted.sort();
    assert_eq!(
        actual_skills, expected_sorted,
        "Modular skills directory set drift under skills/"
    );

    let mut verified_cmds = 0usize;
    let split_shell_words = |line: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        for ch in line.chars() {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch.is_whitespace() {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    };

    for skill_name in expected_skills {
        let skill_dir = skills_root.join(skill_name);
        let canon_skill_dir = fs::canonicalize(&skill_dir).expect("canonicalize skill_dir");
        let skill_rel = format!("skills/{skill_name}/SKILL.md");
        let skill_md = read_rel(&skill_rel);
        assert!(
            skill_md.starts_with("---\n"),
            "{skill_rel} must begin with YAML frontmatter"
        );
        let fm_end = skill_md[4..]
            .find("\n---\n")
            .unwrap_or_else(|| panic!("{skill_rel} must close YAML frontmatter"));
        let header = &skill_md[4..4 + fm_end];
        let expected_name_line = format!("name: {skill_name}");
        assert!(
            header.lines().any(|l| l == expected_name_line)
                && header.lines().any(|l| l == "license: Apache-2.0"),
            "{skill_rel} must declare '{expected_name_line}' and 'license: Apache-2.0'"
        );
        let header_lines: Vec<&str> = header.lines().collect();
        let desc_idx = header_lines
            .iter()
            .position(|l| l.starts_with("description:"))
            .unwrap_or_else(|| panic!("{skill_rel} must declare description"));
        let mut desc_parts: Vec<&str> = Vec::new();
        let desc_first = header_lines[desc_idx]
            .strip_prefix("description:")
            .unwrap()
            .trim();
        if !desc_first.is_empty() && desc_first != ">-" && desc_first != ">" && desc_first != "|" {
            desc_parts.push(desc_first);
        }
        for next in header_lines.iter().skip(desc_idx + 1) {
            if next.starts_with("  ") {
                desc_parts.push(next.trim());
            } else {
                break;
            }
        }
        let desc_text = desc_parts.join(" ");
        assert!(
            (40..=1024).contains(&desc_text.chars().count()),
            "{skill_rel} description length {} out of bounds (40..=1024)",
            desc_text.chars().count()
        );
        let compat_val = header_lines
            .iter()
            .find_map(|l| l.strip_prefix("compatibility:"))
            .map(str::trim)
            .unwrap_or_else(|| panic!("{skill_rel} must declare compatibility"));
        assert!(
            !compat_val.is_empty() && compat_val.chars().count() <= 500,
            "{skill_rel} compatibility must be 1..=500 chars"
        );
        assert!(
            skill_md.lines().count() <= 140,
            "{skill_rel} must stay modular and concise (<= 140 lines)"
        );

        let skill_lic = read_rel(&format!("skills/{skill_name}/LICENSE"));
        assert!(
            skill_lic.contains("Apache License") && skill_lic.contains("Version 2.0"),
            "skills/{skill_name}/LICENSE must contain Apache License 2.0 text"
        );

        let mut md_rels = vec![skill_rel.clone()];
        let refs_dir = skill_dir.join("references");
        if refs_dir.is_dir() {
            for ent in fs::read_dir(&refs_dir).expect("read skill references/") {
                let ent = ent.expect("read references entry");
                let fname = ent.file_name().to_string_lossy().into_owned();
                if fname.ends_with(".md") {
                    md_rels.push(format!("skills/{skill_name}/references/{fname}"));
                }
            }
        }

        for md_rel in md_rels {
            let content = read_rel(&md_rel);
            let mut fence_open: Option<(char, usize)> = None;
            let mut in_bash = false;
            let mut bash_buf = String::new();
            let mut bash_blocks: Vec<String> = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if let Some((fch, flen)) = fence_open {
                    if trimmed.chars().all(|c| c == fch) && trimmed.len() >= flen {
                        if in_bash {
                            bash_blocks.push(std::mem::take(&mut bash_buf));
                        }
                        fence_open = None;
                        in_bash = false;
                        continue;
                    }
                    if in_bash {
                        bash_buf.push_str(line);
                        bash_buf.push('\n');
                    }
                } else if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                    let fch = trimmed.chars().next().unwrap();
                    let flen = trimmed.chars().take_while(|&c| c == fch).count();
                    let info = trimmed[flen..].trim();
                    if fch == '`' && info.contains('`') {
                        continue;
                    }
                    let lang = info.split_whitespace().next().unwrap_or("");
                    assert!(
                        !lang.is_empty()
                            && lang
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-')),
                        "{md_rel}:{} opening fenced code block must declare a valid language",
                        idx + 1
                    );
                    fence_open = Some((fch, flen));
                    in_bash = lang == "bash";
                    bash_buf.clear();
                }
            }
            assert!(
                fence_open.is_none(),
                "{md_rel} has an unclosed fenced code block"
            );

            for block in bash_blocks {
                let joined = block.replace("\\\n", " ");
                for raw_line in joined.lines() {
                    let trimmed = raw_line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let tokens = split_shell_words(trimmed);
                    for tok in &tokens {
                        assert!(
                            tok != "--token" && !tok.starts_with("--token="),
                            "{md_rel} must pass cluster token via CRUSHGRID_TOKEN env var, not --token argv"
                        );
                    }
                    if tokens.first().map(String::as_str) == Some("crushgrid")
                        && let Some(second) = tokens.get(1)
                        && !second.starts_with('-')
                    {
                        let parsed = <crate::Cli as clap::Parser>::try_parse_from(&tokens)
                            .unwrap_or_else(|e| {
                                panic!("Invalid crushgrid CLI invocation in {md_rel}: '{trimmed}' -> {e}")
                            });
                        verified_cmds += 1;
                        match &parsed.command {
                            crate::Commands::Pack { preset, codec, .. }
                            | crate::Commands::Bench { preset, codec, .. } => {
                                crate::codec::Preset::from_str(preset).unwrap_or_else(|e| {
                                    panic!("Invalid --preset '{preset}' in {md_rel}: {e}")
                                });
                                if let Some(c) = codec
                                    && c != "auto"
                                {
                                    crate::codec::CodecId::from_name(c).unwrap_or_else(|e| {
                                        panic!("Invalid --codec '{c}' in {md_rel}: {e}")
                                    });
                                }
                            }
                            crate::Commands::Compress {
                                preset,
                                codec,
                                format,
                                ..
                            } => {
                                crate::codec::Preset::from_str(preset).unwrap_or_else(|e| {
                                    panic!("Invalid --preset '{preset}' in {md_rel}: {e}")
                                });
                                if let Some(c) = codec
                                    && c != "auto"
                                {
                                    crate::codec::CodecId::from_name(c).unwrap_or_else(|e| {
                                        panic!("Invalid --codec '{c}' in {md_rel}: {e}")
                                    });
                                }
                                assert!(
                                    matches!(format.as_str(), "auto" | "zst" | "sqz" | "hsq"),
                                    "Invalid --format '{format}' in {md_rel}"
                                );
                            }
                            crate::Commands::Init { security, .. } => {
                                crate::protocol::SecurityMode::from_str(security).unwrap_or_else(
                                    |e| panic!("Invalid --security '{security}' in {md_rel}: {e}"),
                                );
                            }
                            crate::Commands::Probe { security, .. }
                            | crate::Commands::NetBench { security, .. } => {
                                if let Some(sec) = security {
                                    crate::protocol::SecurityMode::from_str(sec).unwrap_or_else(
                                        |e| panic!("Invalid --security '{sec}' in {md_rel}: {e}"),
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Verify all local Markdown links stay self-contained inside the canonical skill directory
            let md_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(&md_rel)
                .parent()
                .expect("md parent")
                .to_path_buf();
            let mut rest = content.as_str();
            while let Some(pos) = rest.find("](") {
                rest = &rest[pos + 2..];
                if let Some(end) = rest.find(')') {
                    let target = rest[..end].split('#').next().unwrap_or("").trim();
                    if !target.is_empty()
                        && !target.starts_with("http://")
                        && !target.starts_with("https://")
                        && !target.starts_with("mailto:")
                    {
                        assert!(
                            !Path::new(target)
                                .components()
                                .any(|c| matches!(c, std::path::Component::ParentDir)),
                            "{md_rel} must stay self-contained without parent '..' segments (got '{target}')"
                        );
                        let resolved = md_dir.join(target);
                        assert!(
                            resolved.exists(),
                            "{md_rel} has broken local link '{target}'"
                        );
                        let canon_resolved =
                            fs::canonicalize(&resolved).expect("canonicalize link target");
                        assert!(
                            canon_resolved.starts_with(&canon_skill_dir),
                            "{md_rel} link '{target}' escapes standalone skill directory"
                        );
                    }
                    rest = &rest[end + 1..];
                } else {
                    break;
                }
            }
        }
    }
    assert!(
        verified_cmds >= 9,
        "Expected >= 9 verified crushgrid CLI invocations across modular skills, got {verified_cmds}"
    );

    let readme = read_rel("README.md");
    assert!(
        readme.contains("## AI Agent Skill")
            && (readme.contains("npx skills add HusX99/crushgrid")
                || readme.contains("npx skills add \"HusX99/crushgrid\""))
            && readme.contains("`crushgrid`")
            && readme.contains("`crushgrid-cluster`")
            && readme.contains("https://skills.sh/husx99/crushgrid/crushgrid")
            && readme.contains("(skills/crushgrid/SKILL.md)"),
        "README.md must expose concise modular AI Agent Skill one-command install and skills.sh link"
    );
}
